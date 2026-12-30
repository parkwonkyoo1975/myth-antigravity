/**
 * 1일 1독해 그리스 로마 신화(1~4권) 학습지 스튜디오 - Google Apps Script 보안 프록시 (Code.gs)
 *
 * [설계 및 보안 원칙]
 * 1. API 키 격리: GEMINI_API_KEY는 오직 Script Properties(PropertiesService.getScriptProperties())에서만 조회합니다.
 *    클라이언트(HTML/JS), URL 쿼리스트링, 로그, 응답 본문에 절대 노출하지 않습니다.
 * 2. 엔드포인트 최소화: 허용된 action(generate_worksheet, upgrade_worksheet)만 처리하며
 *    디버그·환경변수·API 명세·관리 경로 요청은 전면 거부합니다.
 * 3. 최신 Gemini API 규격: Interactions API(v1/interactions) 및 허용 모델 화이트리스트를 적용하고
 *    store: false 설정으로 외부 서버 저장을 비활성화합니다.
 * 4. 개인정보 비전송: 클라이언트 1차 마스킹에 더해 서버에서 2차 PII(전화번호·이메일·주민번호 패턴) 필터링을 수행합니다.
 * 5. 오류 마스킹: 내부 스택 트레이스·스크립트 경로·원시 업스트림 오류는 응답에 포함하지 않습니다.
 */

const GEMINI_ENDPOINT = 'https://generativelanguage.googleapis.com/v1/interactions';
const API_REVISION = '2026-05-20';
const ALLOWED_ACTIONS = Object.freeze(['generate_worksheet', 'upgrade_worksheet']);
const ALLOWED_MODELS = Object.freeze([
  'gemini-helium',
  'gemini-4-neon',
  'gemini-4-carbon',
  'gemini-3.5-flash-lite'
]);
const DEFAULT_MODEL = 'gemini-helium';
const MAX_PAYLOAD_BYTES = 30 * 1024;
const MAX_REQUESTS_PER_MINUTE = 15;

/** 구조화 JSON 출력 스키마 (책 중심 · 참고 PDF 벤치마킹 4문항 + 어휘 확인) */
const WORKSHEET_JSON_SCHEMA = Object.freeze({
  type: 'object',
  properties: {
    title: { type: 'string', description: '소주제 제목' },
    readingPoint: { type: 'string', description: '선택적 읽기 안내 문장 (기본 빈 문자열)' },
    paragraphs: {
      type: 'array',
      items: { type: 'string' },
      description: '생생한 신화 이야기 문단 배열 (5~6문단, 대화문 포함, 어휘에 * 표시)'
    },
    questions: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          type: { type: 'string', description: 'grid|blank|order|circle|match|choice|ox|essay' },
          prompt: { type: 'string', description: '구체적이고 쉬운 발문' },
          text: { type: 'string', description: 'blank 유형의 ____ 빈칸 포함 문장' },
          cards: { type: 'array', items: { type: 'string' }, description: 'order 유형의 사건 카드 배열(3~4개)' },
          options: { type: 'array', items: { type: 'string' }, description: 'circle 또는 choice(3지선다) 보기 배열' },
          items: { type: 'array', items: { type: 'string' }, description: 'ox 유형의 3개 문장 배열' },
          pairsLeft: { type: 'array', items: { type: 'string' }, description: 'match 유형 왼쪽 항목' },
          pairsRight: { type: 'array', items: { type: 'string' }, description: 'match 유형 오른쪽 항목(섞어서 배치)' },
          answer: { type: 'string', description: '정답 또는 모범 답안' }
        },
        required: ['type', 'prompt', 'answer']
      }
    },
    vocab: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          word: { type: 'string' },
          hanja: { type: 'string', description: '한자어면 훈음, 순우리말이면 빈 문자열' },
          meaning: { type: 'string' },
          example: { type: 'string' }
        },
        required: ['word', 'meaning']
      }
    },
    tip: { type: 'string', description: '권말 해답과 도움말 배경지식' },
    rubric: { type: 'string', description: '선택적 교사용 채점 기준' }
  },
  required: ['title', 'paragraphs', 'questions', 'vocab', 'tip']
});

/** GET 요청 차단: 디버그·명세·환경변수 노출 방지 */
function doGet() {
  return jsonOut_({
    ok: false,
    error: '허용되지 않는 요청 방식입니다. 학습지 스튜디오의 안전한 POST 프록시 호출만 지원합니다.'
  });
}

/** POST 요청 진입점: 화이트리스트 검증 -> 접근코드/속도제한 -> Gemini 중계 */
function doPost(e) {
  try {
    if (!e || !e.postData || typeof e.postData.contents !== 'string') {
      return jsonOut_({ ok: false, error: '요청 본문이 비어 있습니다.' });
    }
    const raw = e.postData.contents;
    if (raw.length > MAX_PAYLOAD_BYTES) {
      return jsonOut_({ ok: false, error: '요청 데이터 크기가 허용 한도(30KB)를 초과했습니다.' });
    }

    let body;
    try {
      body = JSON.parse(raw);
    } catch (_) {
      return jsonOut_({ ok: false, error: 'JSON 요청 형식이 올바르지 않습니다.' });
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return jsonOut_({ ok: false, error: '유효하지 않은 요청 객체입니다.' });
    }

    const action = String(body.action || '');
    if (ALLOWED_ACTIONS.indexOf(action) === -1) {
      return jsonOut_({ ok: false, error: '허용되지 않은 작업 요청입니다.' });
    }

    // 선택적 교사 접근 코드 검증(Script Properties에 PROXY_ACCESS_CODE 설정 시 활성화)
    const props = PropertiesService.getScriptProperties();
    const requiredCode = props.getProperty('PROXY_ACCESS_CODE');
    if (requiredCode && !constantTimeEqual_(String(body.accessCode || ''), requiredCode)) {
      return jsonOut_({ ok: false, error: '접근 코드가 일치하지 않습니다. 학교 관리자에게 확인하세요.' });
    }

    // 분당 요청 수 제한(자율형 스캔·과금 폭주 방어)
    if (!checkRateLimit_()) {
      return jsonOut_({ ok: false, error: '잠시 후 다시 시도해 주세요. 분당 호출 한도를 초과했습니다.' });
    }

    const apiKey = props.getProperty('GEMINI_API_KEY');
    if (!apiKey) {
      return jsonOut_({
        ok: false,
        error: '서버에 GEMINI_API_KEY가 아직 설정되지 않았습니다. Script Properties에 안전하게 등록하세요.'
      });
    }

    const requestedModel = String(body.model || DEFAULT_MODEL);
    const model = ALLOWED_MODELS.indexOf(requestedModel) !== -1 ? requestedModel : DEFAULT_MODEL;

    // 2차 개인정보 패턴 마스킹 및 입력 길이 정제 (책 중심 구조)
    const book = scrubText_(body.book, 120);
    const unit = scrubText_(body.unit, 120);
    const title = scrubText_(body.title, 120);
    const instruction = scrubText_(body.instruction, 600);
    const currentText = scrubText_(body.currentContent, 6000);
    const dayNum = body.day == null || body.day === '' ? null : parseInt(body.day, 10);
    const safeDay = Number.isInteger(dayNum) && dayNum >= 1 && dayNum <= 365 ? dayNum : null;

    if (!title) {
      return jsonOut_({ ok: false, error: '소주제 제목이 필요합니다.' });
    }

    const systemInstruction = [
      '당신은 초등학생이 재미있게 읽을 수 있는 그리스 로마 신화 독해 교재 저작가입니다.',
      '저작권 준수: 기존 상용 교재의 문장·발문·선지를 절대 복제하지 말고 완전히 새롭게 창작하세요.',
      '학생 개인정보(실명, 학번, 전화번호, 이메일 등)를 절대 생성하거나 요청하지 마세요.',
      '본문 기준: A4 세로 1쪽에 알맞은 약 530~650자, 5~6문단, 친근한 이야기체(~했어요, ~했지요), 인물 대화문("...") 필수 포함, 핵심 어휘 2~4개 뒤에 * 표시.',
      '문제 기준: 추상적인 질문 대신 이야기 속 구체적 사실을 확인하는 4문항(grid/blank/order/circle/match/choice 3지선다/ox 3문항 중 서로 다른 4유형), blank에는 ____ 표시, order 카드는 순서 섞기, match pairsRight 섞기, choice 선지에는 ①②③ 접두사 제외.',
      '어휘 확인 3~4개(한자어 훈음 포함, 순우리말은 빈 문자열)와 해답과 도움말용 배경지식 tip을 반드시 지정된 JSON 스키마로 반환하세요.'
    ].join('\n');

    const headerMeta = '책: ' + (book || '그리스 로마 신화') +
      (safeDay ? ' / ' + safeDay + '일차' : '') +
      ' / 단원: ' + (unit || '기본 단원') +
      ' / 소주제: ' + title;

    const userPrompt = action === 'upgrade_worksheet'
      ? [
          '[작업] 기존 학습지를 교사 요청에 따라 다듬고 업그레이드하세요.',
          headerMeta,
          '교사 요청: ' + (instruction || '이야기를 더 생생하게 하고 문제를 구체적으로 보완해 주세요.'),
          '현재 학습지 데이터:\n' + currentText
        ].join('\n')
      : [
          '[작업] 다음 주제의 A4 1쪽 분량 신화 이야기와 읽은 것 확인하기 4문항을 창작하세요.',
          headerMeta,
          '추가 요청: ' + (instruction || '등장인물의 행동과 사건 흐름이 한눈에 그려지도록 작성하세요.')
        ].join('\n');

    const payload = {
      model: model,
      store: false,
      system_instruction: systemInstruction,
      input: userPrompt,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: WORKSHEET_JSON_SCHEMA
      }
    };

    const res = UrlFetchApp.fetch(GEMINI_ENDPOINT, {
      method: 'post',
      contentType: 'application/json',
      headers: {
        'x-goog-api-key': apiKey,
        'Api-Revision': API_REVISION
      },
      payload: JSON.stringify(payload),
      muteHttpExceptions: true
    });

    const status = res.getResponseCode();
    if (status < 200 || status >= 300) {
      return jsonOut_({
        ok: false,
        error: status === 429
          ? 'AI 호출 한도에 도달했습니다. 잠시 후 다시 시도하세요.'
          : 'AI 생성 서비스 응답 처리 중 오류가 발생했습니다. 로컬 편집 모드는 계속 사용할 수 있습니다.'
      });
    }

    const parsed = JSON.parse(res.getContentText() || '{}');
    const outputText = extractOutputText_(parsed);
    if (!outputText) {
      return jsonOut_({ ok: false, error: 'AI 응답 텍스트를 확인할 수 없습니다.' });
    }

    const worksheet = sanitizeWorksheet_(JSON.parse(outputText));
    return jsonOut_({ ok: true, model: model, worksheet: worksheet });
  } catch (_) {
    // 내부 스택 트레이스·원인 정보는 절대 클라이언트에 노출하지 않음
    return jsonOut_({
      ok: false,
      error: '요청 처리 중 예기치 않은 문제가 발생했습니다. 잠시 후 다시 시도해 주세요.'
    });
  }
}

/** Interactions API steps 배열에서 최종 model_output 텍스트 추출 */
function extractOutputText_(resJson) {
  if (!resJson || !Array.isArray(resJson.steps)) return '';
  const parts = [];
  for (let i = 0; i < resJson.steps.length; i++) {
    const step = resJson.steps[i];
    if (step && step.type === 'model_output' && Array.isArray(step.content)) {
      for (let j = 0; j < step.content.length; j++) {
        const c = step.content[j];
        if (c && c.type === 'text' && typeof c.text === 'string') {
          parts.push(c.text);
        }
      }
    }
  }
  return parts.join('').trim();
}

/** AI 출력물 필드 화이트리스트 정제 및 길이 제한 */
function sanitizeWorksheet_(ws) {
  const safeTypes = ['grid', 'blank', 'order', 'circle', 'match', 'choice', 'ox', 'essay'];
  const paras = Array.isArray(ws.paragraphs)
    ? ws.paragraphs.slice(0, 8).map(function (p) { return scrubText_(p, 900); }).filter(Boolean)
    : [];
  const questions = Array.isArray(ws.questions)
    ? ws.questions.slice(0, 6).map(function (q) {
        const t = safeTypes.indexOf(String(q.type || '')) !== -1 ? String(q.type) : 'blank';
        return {
          type: t,
          prompt: scrubText_(q.prompt, 400),
          text: scrubText_(q.text, 300),
          cards: Array.isArray(q.cards) ? q.cards.slice(0, 4).map(function (c) { return scrubText_(c, 120); }) : [],
          options: Array.isArray(q.options) ? q.options.slice(0, 5).map(function (o) { return scrubText_(o, 180); }) : [],
          items: Array.isArray(q.items) ? q.items.slice(0, 4).map(function (it) { return scrubText_(it, 200); }) : [],
          pairsLeft: Array.isArray(q.pairsLeft) ? q.pairsLeft.slice(0, 4).map(function (o) { return scrubText_(o, 120); }) : [],
          pairsRight: Array.isArray(q.pairsRight) ? q.pairsRight.slice(0, 4).map(function (o) { return scrubText_(o, 120); }) : [],
          answer: scrubText_(q.answer, 400)
        };
      })
    : [];
  const vocab = Array.isArray(ws.vocab)
    ? ws.vocab.slice(0, 5).map(function (v) {
        return {
          word: scrubText_(v.word, 40),
          hanja: scrubText_(v.hanja, 80),
          meaning: scrubText_(v.meaning, 220),
          example: scrubText_(v.example, 180)
        };
      }).filter(function (v) { return Boolean(v.word && v.meaning); })
    : [];

  return {
    title: scrubText_(ws.title, 120),
    readingPoint: scrubText_(ws.readingPoint, 240),
    paragraphs: paras,
    questions: questions,
    vocab: vocab,
    tip: scrubText_(ws.tip, 450),
    rubric: scrubText_(ws.rubric, 450)
  };
}

/** 제어문자 제거, 개인정보 패턴 2차 마스킹, 길이 제한 */
function scrubText_(value, maxLen) {
  let s = String(value == null ? '' : value)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim();
  s = s.replace(/\b01[016789][-\s]?\d{3,4}[-\s]?\d{4}\b/g, '[연락처 제외]');
  s = s.replace(/\b\d{6}[-\s]?[1-4]\d{6}\b/g, '[식별번호 제외]');
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[이메일 제외]');
  return s.slice(0, maxLen || 300);
}

/** 상수 시간 문자열 비교(타이밍 공격 완화) */
function constantTimeEqual_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** CacheService 기반 전역 분당 호출 제한 */
function checkRateLimit_() {
  const cache = CacheService.getScriptCache();
  const bucket = 'rl_' + Math.floor(Date.now() / 60000);
  const count = parseInt(cache.get(bucket) || '0', 10);
  if (count >= MAX_REQUESTS_PER_MINUTE) return false;
  cache.put(bucket, String(count + 1), 90);
  return true;
}

/** JSON 응답 헬퍼 */
function jsonOut_(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
