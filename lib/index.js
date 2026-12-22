// dsh-prompt-custom（独立移植版 · 二开精简版）— host 半边
//
// ── 二开说明（0.21.0）────────────────────────────────────────────────────────
// 原版包含：提示词注入 + 技能库 + 知识库 + 漏洞报告 + 渗透作业链（任务台账/自动续跑）。
// 本版**只保留提示词模块**：
//   · 保留：配置读写（enabled/mode/text/cards）、系统提示词注入（append/replace）、
//           /config、/toggle、/preview 路由。
//   · 删除：skills.js / aboutsecurity.js / knowledge.js / findings.js / automation.js
//           及其全部路由（/skills /knowledge /findings /campaigns /match /sessions /diagnostics）、
//           campaign 会话节与固定规则节、autopilot、原生工具注册。
//   · 卡片新增 desc 字段：预设提示词列表显示一句话描述（UI 同步支持）。
//
// ── 注入作用域（0.3.0 修复，保留）────────────────────────────────────────────
// 内核 SystemPrompt 的节注册表是分层的（@deepseek-ai/dsh-scope 的 ScopedLayers）：
// 一个全局层 + 每个 agent 一个 scoped 层。「替换官方人设」的正确语义是：用**同名节**注册到
// **更近的作用域**（agent.ctx.inject(['systemPrompt'], ...)），落在 agent 层遮蔽全局 persona。
// 节的 text 传**函数**（内核每步装配都重新求值），改文本无需重注册；只有「启用开关」或
// 「append↔replace 模式」变化才需要重注册（两种模式的节名不同）。
//
// 配置存 $DSH_HOME/prompt-custom.json；读写走插件自己的 webServer 路由。
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

export const name = 'dsh-prompt-custom';
export const inject = ['systemPrompt', 'webServer'];

const SECTION_CUSTOM = 'dsh:custom-prompt';
// 官方固定开场白独立于 deployment persona，必须按它自己的节名覆盖。
const SECTION_HARNESS_IDENTITY = 'harness:identity';
// 与内核同名才叫「替换」；改名只会变成并列追加（dsh-system-prompt/lib/index.js:49-57）。
const SECTION_PERSONA_PREFIX = 'deployment:persona-prefix';
const SECTION_PERSONA_SUFFIX = 'deployment:persona-suffix';
// 内核 SECTION_ORDERS 的兜底值，仅当 getSectionOrder 取不到时使用。
const ORDER_PERSONA_PREFIX = 0;
const ORDER_PERSONA_SUFFIX = 10200;
const ORDER_HARNESS_IDENTITY = -1000;
const CONFIG_ROUTE = '/api/dsh-prompt-custom/config';
const PREVIEW_ROUTE = '/api/dsh-prompt-custom/preview';
const TOGGLE_ROUTE = '/api/dsh-prompt-custom/toggle';
// HTTP 接口协议版本。client 会核对它：宿主 Node 进程不重启就不会换插件代码，
// 而页面一刷新就会拿到新的 client bundle —— 这个错配必须能被 UI 说清楚。
const API_PROTO = 11;
const PLUGIN_VERSION = '0.21.6';

function configPath() {
  const home = process.env.DSH_HOME && String(process.env.DSH_HOME).trim()
    ? String(process.env.DSH_HOME).trim()
    : path.join(os.homedir(), '.dsh');
  return path.join(home, 'prompt-custom.json');
}

function readFileConfig() {
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath(), 'utf8'));
    // 必须是**非数组**的普通对象。数组也满足 typeof === 'object'，若不排除，
    // 它会被当成 {"0":..,"1":..} 到处流窜。
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch { return null; }
}

/**
 * 写配置。**只覆盖本插件拥有的字段，保留磁盘上其它键**（非破坏性写盘）。
 * 这个文件可能被另一个版本的插件写过；旧版本不能把用户在新版本里的设置不可逆地抹掉。
 */
function writeFileConfig(cfg) {
  const file = configPath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  let base = {};
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) base = raw;
  } catch { /* 文件不存在或已损坏：从空对象开始 */ }
  const out = { ...base, ...cfg };
  fs.writeFileSync(file, JSON.stringify(out, null, 2) + '\n', 'utf8');
  return file;
}

// 提示词卡的上限与字段规格（client 侧 CARDS_MAX 与 CARD_ID 判据必须与这里配对）。
const MAX_CARDS = 50;
const CARD_NAME_MAX = 60;
const CARD_DESC_MAX = 200;
const CARD_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** 与 client 的 newCardId() 同形状（主机侧只做兜底：手工编辑的文件里缺 id 时补一个）。 */
function makeCardId() {
  return 'c' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

/**
 * 净化卡片数组。**非数组一律归 []**（不是 null）。
 * 逐张净化：非对象/双空（name 与 text 都为空）丢弃；name/desc 截断；id 缺失或不合规补发。
 * desc（二开新增）：一句话描述，超出截断；缺省为空串。
 */
function sanitizeCards(input) {
  if (!Array.isArray(input)) return [];
  const out = [];
  for (const raw of input) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const text = typeof raw.text === 'string' ? raw.text : '';
    let name = typeof raw.name === 'string' ? raw.name.trim() : '';
    let desc = typeof raw.desc === 'string' ? raw.desc.trim() : '';
    if (name.length > CARD_NAME_MAX) name = name.slice(0, CARD_NAME_MAX);
    if (desc.length > CARD_DESC_MAX) desc = desc.slice(0, CARD_DESC_MAX);
    if (!name && !text) continue;
    const id = typeof raw.id === 'string' && CARD_ID.test(raw.id) ? raw.id : makeCardId();
    out.push({ id, name: name || '未命名卡片', desc, text });
    if (out.length >= MAX_CARDS) break;
  }
  return out;
}

function normalize(input) {
  const src = input && typeof input === 'object' ? input : {};
  return {
    enabled: src.enabled === true,
    mode: src.mode === 'replace' ? 'replace' : 'append',
    text: typeof src.text === 'string' ? src.text : '',
    cards: sanitizeCards(src.cards)
  };
}

function isLoopback(req) {
  const ra = (req.socket && req.socket.remoteAddress) || '';
  return ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
}

function sendJson(res, status, body) {
  const data = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(data.length)
  });
  res.end(data);
}

function readBody(req, limit = 256 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('payload too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { reject(new Error('invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

// 内核的变量语法（dsh-system-prompt/lib/index.js:58-61）。
const VAR_GROUP = /^\{\{([^{}]*)\}\}/;
const VAR_NAME = /^[a-z][a-z0-9_]*$/;

/** 新建一个变量扫描结果。 */
function newSink() { return { missing: new Set(), malformed: new Set() }; }

/**
 * 只扫描不替换：找出配置文本里会被内核判为「未知/畸形变量」的引用。
 * 内核 renderPrompt 对未知变量是**抛错**（会让整轮运行失败），
 * 这里把它变成设置页上的一条可见警告。
 */
function scanVariables(text, known, sink) {
  if (typeof text !== 'string' || !text.includes('{{')) return;
  let last = 0;
  for (let open = text.indexOf('{{'); open >= 0; open = text.indexOf('{{', last)) {
    const group = VAR_GROUP.exec(text.slice(open));
    if (group === null) { last = open + 2; continue; }
    const name = group[0].slice(2, -2);
    if (!VAR_NAME.test(name)) sink.malformed.add(name);
    else if (!known.has(name)) sink.missing.add(name);
    last = open + group[0].length;
  }
}

/**
 * 预览用的插值：已知变量替换成实际值，未知/畸形**原样保留**（预览要宽容）。
 */
function interpolateText(text, variables, sink) {
  if (typeof text !== 'string') return '';
  if (!text.includes('{{')) return text;
  let out = '';
  let last = 0;
  for (let open = text.indexOf('{{'); open >= 0; open = text.indexOf('{{', last)) {
    const group = VAR_GROUP.exec(text.slice(open));
    if (group === null) { out += text.slice(last, open + 2); last = open + 2; continue; }
    const name = group[0].slice(2, -2);
    const known = VAR_NAME.test(name);
    const value = known && Object.hasOwn(variables, name) ? variables[name] : undefined;
    if (known && value !== undefined) {
      out += text.slice(last, open) + String(value);
    } else {
      if (known) sink.missing.add(name); else sink.malformed.add(name);
      out += text.slice(last, open + group[0].length);
    }
    last = open + group[0].length;
  }
  return out + text.slice(last);
}

/** 把装配结果渲染成预览文本（含变量替换）。 */
function renderSections(assembly, sink) {
  const secs = (assembly && assembly.sections) || [];
  const vars = (assembly && assembly.variables) || {};
  return secs
    .filter(Boolean)
    .map((s) => {
      const raw = typeof s.text === 'string' ? s.text : String((s && s.text) || '');
      return s.interpolate === false ? raw : interpolateText(raw, vars, sink);
    })
    .filter((t) => t && t.trim())
    .join('\n\n');
}

/** 只取节名（assemble() 返回的 section 没有 order，这里也不返回）。 */
function sectionNames(assembly) {
  return ((assembly && assembly.sections) || [])
    .filter(Boolean)
    .map((s) => ({ name: s.name }));
}

/**
 * 本版本认识的配置字段。之外的键 = 这个配置文件是**另一个版本**的插件写的。
 * 不回传就等于让「配置 schema 演进」变成又一次静默失效。
 */
const KNOWN_CONFIG_KEYS = new Set(['enabled', 'mode', 'text', 'cards']);

export function apply(ctx) {
  const log = (msg) => { try { ctx.logger?.info?.(msg); } catch { console.log(msg); } };
  const warn = (msg) => { try { ctx.logger?.warn?.(msg); } catch { console.warn(msg); } };

  let live = (function seedFromBundle() {
    // 首次运行种子：目标机器上还没有 $DSH_HOME/prompt-custom.json 时，
    // 把随包自带的 prompt-custom.json（4 张预设卡 + 默认生效卡）落盘，开箱即用。
    // 只在文件**不存在**时动作：已有配置（哪怕是损坏的）绝不覆盖。
    const file = configPath();
    if (!fs.existsSync(file)) {
      try {
        const seed = JSON.parse(fs.readFileSync(new URL('../prompt-custom.json', import.meta.url), 'utf8'));
        if (seed && typeof seed === 'object' && !Array.isArray(seed)) {
          const written = writeFileConfig(normalize(seed));
          log('[dsh-prompt-custom] 首次运行：已从插件包种子初始化 ' + written);
        }
      } catch (error) {
        warn('[dsh-prompt-custom] 种子配置读取失败（跳过，使用空配置）：' + String((error && error.message) || error));
      }
    }
    return normalize({ ...(readFileConfig() || {}) });
  })();
  let lastError = null;                 // 最近一次注入失败的内核原文；null = 无错误
  const entries = new Map();            // agent -> { shape: 'off'|'append'|'replace', fiber }
  let lastAgent = null;                 // 供 /preview 选作用域

  // 切换预设提示词时（同一节名文本变化），内核 admission 的默认通知只有一句
  // "The following replaces the earlier instructions from <节名>"，而旧提示词文本
  // 仍留在会话系统头里 —— 两个 2 万字符级的强人设并存，模型容易融合/摇摆，
  // 表现为「切换时灵时不灵」。replacement 允许自定义这条通知：写成更强的
  // 「旧指令立即全部作废」指令，让换卡在老会话里也尽量确定地生效。
  // （彻底干净的生效方式仍是切换后新建会话 —— 那时系统头只有新提示词。）
  /** 当前配置对应的注入形态；'off' 表示不该有任何自定义节。 */
  const desiredShape = () => {
    if (!live.enabled || !String(live.text || '').trim()) return 'off';
    return live.mode === 'replace' ? 'replace' : 'append';
  };

  /**
   * 节文本用函数：内核每次装配都重新求值，所以改文本无需重注册、下一步就生效。
   * 这里**不做**「形态/开关是否仍匹配」的判断：那种判断的失败形态是返回空串，
   * 而 replace 模式下空串会把官方人设整段抹掉（比多留一步旧文案严重得多）。
   * textShadow 专门堵「文本被清空的转换窗口」：清空文本会让 desiredShape 变 'off'，
   * 而销毁已注册的 replace 节是在后续微任务里完成的；在两者之间内核若恰好装配一次，
   * 空串就会把官方人设抹掉。清空时沿用上一份非空文本，节随后就被销毁、官方人设自然恢复。
   */
  let textShadow = String(live.text || '');
  const currentText = () => {
    const text = String(live.text || '');
    if (text.trim()) textShadow = text;
    return textShadow;
  };

  const orderOf = (sp, key, fallback) => {
    try {
      const v = typeof sp.getSectionOrder === 'function' ? sp.getSectionOrder(key) : undefined;
      return Number.isFinite(v) ? v : fallback;
    } catch { return fallback; }
  };

  // 安装/卸载串行化：agent/created（内核 serial 且被 await）与设置页保存可能并发，
  // 交错会留下「注册了一半」，或对同一 agent 重复注册（后者会撞内核重名保护）。
  // 这条队列**永不 reject**：失败一律降级成 lastError（再由设置页显示出来）。
  let queue = Promise.resolve();
  const serialize = (fn) => {
    const next = queue.then(fn, fn).catch((error) => {
      lastError = String((error && error.message) || error);
      warn('[dsh-prompt-custom] 安装队列异常（已降级）：' + lastError);
    });
    queue = next;
    return next;
  };

  const disposeEntry = async (agent) => {
    const entry = entries.get(agent);
    if (!entry) return;
    entries.delete(agent);
    if (lastAgent === agent) lastAgent = null;
    if (!entry.fiber) return;
    try { await entry.fiber.dispose(); } catch { /* agent 作用域通常已随之销毁 */ }
  };

  /**
   * 在一个 agent 的作用域里装上（或卸下）自定义节。
   * 调用方负责串行化（install / reinstallAll 已持锁）。
   */
  const installInner = async (agent) => {
    if (!agent || !agent.ctx || typeof agent.ctx.inject !== 'function') return;
    const shape = desiredShape();
    const entry = entries.get(agent);
    if (entry && entry.shape === shape) return;      // 形态没变：文本函数自己会跟上
    if (entry) await disposeEntry(agent);
    if (shape === 'off') { entries.set(agent, { shape: 'off', fiber: null }); return; }

    let fiber = null;
    try {
      fiber = agent.ctx.inject(['systemPrompt'], (scope) => {
        try {
          const sp = scope.systemPrompt;
          // 仅在自定义提示词生效的 agent 层移除官方固定开场白。
          // 不改用户正文；禁用插件/清空正文时随该 fiber 一起卸载，恢复官方默认。
          sp.section({
            name: SECTION_HARNESS_IDENTITY,
            order: orderOf(sp, 'HARNESS_IDENTITY', ORDER_HARNESS_IDENTITY),
            text: ''
          });
          if (shape === 'replace') {
            // 同名才叫替换；suffix 必须**显式补空节**，否则全局 suffix 仍然生效
            // （merge 只覆盖出现过的名字）。
            sp.section({
              name: SECTION_PERSONA_PREFIX,
              order: orderOf(sp, 'DEPLOYMENT_PERSONA_PREFIX', ORDER_PERSONA_PREFIX),
              text: currentText
            });
            sp.section({
              name: SECTION_PERSONA_SUFFIX,
              order: orderOf(sp, 'DEPLOYMENT_PERSONA_SUFFIX', ORDER_PERSONA_SUFFIX),
              text: ''
            });
          } else {
            sp.section({
              name: SECTION_CUSTOM,
              order: orderOf(sp, 'DEPLOYMENT_PERSONA_SUFFIX', ORDER_PERSONA_SUFFIX) + 1,
              text: currentText
            });
          }
          lastError = null;
        } catch (error) {
          lastError = String((error && error.message) || error);
          warn('[dsh-prompt-custom] 注入失败（agent ' + (agent.id || '?') + '）：' + lastError);
        }
      });
      await fiber;                                   // 等装载完，状态才准
      entries.set(agent, { shape, fiber });
      lastAgent = agent;
      log('[dsh-prompt-custom] 已注入 agent ' + (agent.id || '?') + '：mode=' + shape);
    } catch (error) {
      lastError = String((error && error.message) || error);
      warn('[dsh-prompt-custom] agent 作用域注册失败：' + lastError);
      try { await fiber?.dispose?.(); } catch { /* ignore */ }
      entries.set(agent, { shape: 'off', fiber: null });
    }
  };

  const install = (agent) => serialize(() => installInner(agent));

  /** 配置变化后，把所有已知 agent 的注入形态刷成当前配置。 */
  const reinstallAll = () => serialize(async () => {
    for (const agent of [...entries.keys()]) await installInner(agent);
  });

  // ---- 生命周期 ----
  // 补历史 agent（宿主插件 apply 时通常为空；HMR / 后启用时才有意义）。
  try {
    const agents = typeof ctx.get === 'function' ? ctx.get('agents') : undefined;
    const list = agents && typeof agents.list === 'function' ? agents.list() : [];
    for (const agent of list || []) install(agent);
  } catch (error) {
    warn('[dsh-prompt-custom] 补历史 agent 失败（忽略）：' + ((error && error.message) || error));
  }

  // agent/created 是 serial 且被 await 的：这里装好的节一定参与该 agent 的第一次装配。
  // 注意 listener 抛错会让会话创建失败（内核语义），所以一律吞掉并记进 lastError。
  ctx.on('agent/created', async ({ agent } = {}) => {
    if (!agent) return;
    lastAgent = agent;
    if (!entries.has(agent)) entries.set(agent, { shape: 'off', fiber: null });
    await install(agent);
  });

  ctx.on('agent/disposed', ({ agent } = {}) => {
    if (!agent) return;
    const entry = entries.get(agent);
    if (!entry) return;
    entries.delete(agent);
    if (lastAgent === agent) lastAgent = null;
    // 节本身注册在 agent 的作用域 fiber 上，会随 agent 一起销毁；这里只清记录。
    // 刻意**不 await** dispose：agent 作用域此时已在拆除，若 dispose 悬挂会卡死
    // 上面那条串行队列，让后续所有 agent 都装不上。
    try {
      const p = entry.fiber?.dispose?.();
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch { /* ignore */ }
  });

  const setConfig = async (next) => {
    live = normalize({ ...live, ...next });
    try { writeFileConfig(live); }
    catch (error) { warn('[dsh-prompt-custom] 持久化失败：' + ((error && error.message) || error)); }
    await reinstallAll();
    return live;
  };

  /** 给设置页用的真实状态：armed=配置就绪、injected=当前已注入的活 agent 数、lastError=内核原文。 */
  const status = () => {
    let injected = 0;
    for (const entry of entries.values()) if (entry.shape !== 'off') injected++;
    return {
      proto: API_PROTO,
      version: PLUGIN_VERSION,
      armed: desiredShape() !== 'off',
      agents: entries.size,
      injected,
      lastError,
      unknownConfigKeys: detectUnknownConfigKeys(),
      path: configPath()
    };
  };

  // 变量告警必须同时挂在 /config 上：未知变量会让内核 renderPrompt 抛错 →
  // 每一轮模型步都失败。已知变量名一律从内核真实装配的 variables 里取，绝不写死。
  let knownVarNames = null;
  const refreshKnownVars = async () => {
    try {
      const assembly = await ctx.systemPrompt.assemble({});
      knownVarNames = new Set(Object.keys((assembly && assembly.variables) || {}));
    } catch { /* 保持上一次的集合，宁可不报也不要误报 */ }
    return knownVarNames;
  };
  const variableWarnings = () => {
    const sink = newSink();
    if (knownVarNames) {
      for (const key of ['text']) {
        try { scanVariables(String(live[key] || ''), knownVarNames, sink); } catch { /* ignore */ }
      }
    }
    return { unknownVariables: [...sink.missing], malformedVariables: [...sink.malformed] };
  };

  const detectUnknownConfigKeys = () => {
    try {
      const raw = readFileConfig();
      return raw ? Object.keys(raw).filter((k) => !KNOWN_CONFIG_KEYS.has(k)) : [];
    } catch { return []; }
  };

  // ---- HTTP 路由（回环限制） ----
  ctx.inject(['webServer'], (webCtx) => {
    const route = (p, handler) => {
      webCtx.effect(
        () => webCtx.webServer.register({ kind: 'exact', path: p, handler }),
        'dsh-prompt-custom: route ' + p
      );
    };

    route(TOGGLE_ROUTE, async (req, res) => {
      if (!isLoopback(req)) { res.writeHead(403); res.end('forbidden'); return; }
      if (req.method === 'GET' || req.method === 'HEAD') {
        const fromDisk = readFileConfig();
        if (fromDisk) live = normalize({ ...live, ...fromDisk });
        await reinstallAll();
        sendJson(res, 200, { ok: true, enabled: live.enabled });
        return;
      }
      if (req.method === 'POST') {
        try {
          const body = await readBody(req, 1024);
          if (!body || typeof body !== 'object' || Array.isArray(body) || typeof body.enabled !== 'boolean') {
            sendJson(res, 400, { ok: false, message: 'enabled must be a boolean' });
            return;
          }
          const fromDisk = readFileConfig();
          if (fromDisk) live = normalize({ ...live, ...fromDisk });
          const saved = await setConfig({ enabled: body.enabled });
          sendJson(res, 200, { ok: true, enabled: saved.enabled });
        } catch (error) {
          sendJson(res, 400, { ok: false, message: String((error && error.message) || error) });
        }
        return;
      }
      res.writeHead(405, { allow: 'GET, HEAD, POST' });
      res.end();
    });

    route(CONFIG_ROUTE, async (req, res) => {
      if (!isLoopback(req)) { res.writeHead(403); res.end('forbidden'); return; }
      if (req.method === 'GET' || req.method === 'HEAD') {
        // 以磁盘为准回读一次，保证多窗口一致；回读之后必须把注入形态对齐一次
        // （形态没变时 installInner 会直接早退）。
        const fromDisk = readFileConfig();
        if (fromDisk) live = normalize({ ...live, ...fromDisk });
        await refreshKnownVars();
        await reinstallAll();
        sendJson(res, 200, { ok: true, config: live, ...status(), ...variableWarnings() });
        return;
      }
      if (req.method === 'POST') {
        try {
          // 上限 2MB：主文本 + 最多 50 张卡片。默认 256KB 对卡片集太紧。
          const body = await readBody(req, 2 * 1024 * 1024);
          // 部分更新语义：body 里哪个字段在场就更新哪个（setConfig 会与 live 合并）。
          // cards 只认数组：非数组 strip 掉，不得把磁盘上已有的卡片清空。
          const patch = body && typeof body === 'object' && !Array.isArray(body) ? { ...body } : {};
          if ('cards' in patch && !Array.isArray(patch.cards)) delete patch.cards;
          const saved = await setConfig(patch);
          await refreshKnownVars();
          sendJson(res, 200, { ok: true, config: saved, ...status(), ...variableWarnings() });
        } catch (error) {
          sendJson(res, 400, { ok: false, message: String((error && error.message) || error) });
        }
        return;
      }
      res.writeHead(405, { allow: 'GET, HEAD, POST' });
      res.end();
    });

    // 预览分两份，语义必须分开：
    //   official  = assemble({})，**不含**按 agent 注入的自定义节 → 就是「官方提示词」。
    //   effective = assemble({agent, scope: agent})，模型这一步真正看到的全文，
    //               替换模式下能看出官方 persona 确实被遮蔽了。
    route(PREVIEW_ROUTE, async (req, res) => {
      if (!isLoopback(req)) { res.writeHead(403); res.end('forbidden'); return; }
      if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { allow: 'GET, HEAD' }); res.end(); return; }
      let agent = lastAgent && entries.has(lastAgent) ? lastAgent : null;
      if (!agent) { for (const a of entries.keys()) { agent = a; break; } }
      try {
        const sink = newSink();
        const officialAssembly = await ctx.systemPrompt.assemble({});
        const official = renderSections(officialAssembly, sink);
        let effective = official;
        let sections = sectionNames(officialAssembly);
        if (agent) {
          const scopedAssembly = await ctx.systemPrompt.assemble({ agent, scope: agent });
          effective = renderSections(scopedAssembly, sink);
          sections = sectionNames(scopedAssembly);
        }
        await refreshKnownVars();
        sendJson(res, 200, {
          ok: true,
          official,
          effective,
          // 兼容字段：text 固定给 official（旧客户端的按钮语义就是「官方提示词」）
          text: official,
          scoped: !!agent,
          agentId: agent ? (agent.id || null) : null,
          sections,
          ...variableWarnings(),
          ...status()
        });
      } catch (error) {
        sendJson(res, 500, { ok: false, message: String((error && error.message) || error) });
      }
    });
  });
}
