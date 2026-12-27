/* Linen progressive radial audit view.
 * Pure model builders are exported via CommonJS for Node tests and attached to
 * window.LinenAuditRadial for the Alpine workbench. DOM is only touched by mount().
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.LinenAuditRadial = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  let instanceSeq = 0;

  // Fact and intent type mapping mirrors server/audit_process.py by_type.
  const STAGES = [
    { id: 'snapshot', title: '目标与源码快照', short: '源码快照', angle: -90, factTypes: ['source_snapshot'], intentTypes: [] },
    { id: 'recon', title: '侦察与架构', short: '侦察与架构', angle: -45, factTypes: ['architecture_map', 'skill_recon', 'recon_summary'], intentTypes: ['skill-recon', 'recon'] },
    { id: 'coverage', title: '覆盖计划', short: '覆盖计划', angle: 0, factTypes: ['skill_scope_plan', 'coverage_plan', 'coverage_unit', 'coverage_gap', 'consumer_chain_plan'], intentTypes: [] },
    { id: 'hunt', title: '分波狩猎', short: '分波狩猎', angle: 45, factTypes: ['candidate_finding', 'hypothesis', 'hypothesis_batch', 'chain_beacon', 'ledger_claim', 'ledger_refutation'], intentTypes: ['hunt'] },
    { id: 'critic', title: '覆盖复盘', short: '覆盖复盘', angle: 90, factTypes: ['coverage_critic'], intentTypes: ['coverage-critic'] },
    { id: 'candidate_review', title: '候选复核', short: '候选复核', angle: 135, factTypes: ['finding_record'], intentTypes: ['verify-candidate'], diamond: true },
    { id: 'record_review', title: '独立记录复核', short: '记录复核', angle: 180, factTypes: ['finding_replacement', 'finding_verified', 'finding_dropped', 'reproduction', 'negative_control', 'harness_reproduction', 'patch_verification', 'harness_patch_verification'], intentTypes: ['verify-record', 'poc:isolated', 'poc:oracle', 'harness-reproduction', 'harness-patch-preflight'], diamond: true },
    { id: 'report', title: '报告与产物', short: '报告与产物', angle: 225, factTypes: ['skill_audit_summary', 'audit_summary'], intentTypes: ['complete'] },
  ];
  const STAGE_BY_ID = Object.fromEntries(STAGES.map(s => [s.id, s]));
  const STATE_LABEL = { not_recorded: '未记录', pending: '待执行', running: '进行中', recorded: '已记录' };
  const RUN_STATUS_LABEL = { in_progress: '运行中', running: '运行中', completed: '已完成', completed_with_residuals: '完成·有未决', stopped: '已停止', incomplete: '未完成', active: '进行中' };

  const COVERAGE_LABELS = {
    unknown: '未知', in_progress: '进行中', partial: '部分覆盖', declared_complete: '声明完成',
  };

  function polar(r, deg) {
    const a = (deg * Math.PI) / 180;
    return [r * Math.cos(a), r * Math.sin(a)];
  }
  function clip(s, n) {
    const str = String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
    return str.length > n ? str.slice(0, Math.max(1, n - 1)) + '…' : str;
  }
  function uniq(arr) { return [...new Set(arr.filter(Boolean))]; }

  function boxEdge(n, tx, ty, pad) {
    const dx = tx - n.cx, dy = ty - n.cy;
    if (!dx && !dy) return [n.cx, n.cy];
    if (n.shape === 'diamond') {
      const hw = n.w / 2 + pad, hh = n.h / 2 + pad * 0.7;
      const s = 1 / (Math.abs(dx) / hw + Math.abs(dy) / hh);
      return [n.cx + dx * s, n.cy + dy * s];
    }
    const s = 1 / Math.max(Math.abs(dx) / (n.w / 2 + pad), Math.abs(dy) / (n.h / 2 + pad));
    return [n.cx + dx * s, n.cy + dy * s];
  }

  function quadPath(a, b, cx, cy) {
    const [sx, sy] = boxEdge(a, cx, cy, 3);
    const [ex, ey] = boxEdge(b, cx, cy, 5);
    return `M${sx.toFixed(1)} ${sy.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${ex.toFixed(1)} ${ey.toFixed(1)}`;
  }

  function radialQuadPath(a, b, ctrlPolar, bow = 1.06) {
    let cx, cy;
    if (ctrlPolar) {
      [cx, cy] = polar(ctrlPolar[0], ctrlPolar[1]);
    } else {
      const r0 = Math.hypot(a.cx, a.cy), r1 = Math.hypot(b.cx, b.cy);
      const a0 = Math.atan2(a.cy, a.cx);
      let a1 = Math.atan2(b.cy, b.cx), da = a1 - a0;
      while (da > Math.PI) da -= 2 * Math.PI;
      while (da < -Math.PI) da += 2 * Math.PI;
      const midA = a0 + da * 0.5;
      const rc = (r0 === 0 || r1 === 0) ? Math.max(r0, r1) * 0.5 : Math.max(r0, r1) * bow;
      cx = rc * Math.cos(midA); cy = rc * Math.sin(midA);
    }
    return quadPath(a, b, cx, cy);
  }

  function makeEdgeObj(id, from, to, kind, ctrlPolar) {
    return { id, from, to, kind, ctrlPolar: ctrlPolar || null, visible: false, active: false, d: '' };
  }

  function finalizeGeometry(model) {
    const byId = Object.fromEntries(model.nodes.map(n => [n.id, n]));
    model.nodes.forEach(n => {
      n.x = n.cx - n.w / 2;
      n.y = n.cy - n.h / 2;
      n.factRefs = (n.factRefs || []).slice(0, 40);
    });
    model.edges.forEach(e => {
      const a = byId[e.from], b = byId[e.to];
      e.d = a && b ? radialQuadPath(a, b, e.ctrlPolar) : '';
    });
    return model;
  }

  function factTitle(f) {
    return f.title || f.display_title || clip(f.description, 40) || f.id;
  }

  // Live and native-replay model: replay frames supply cumulative project snapshots.
  function buildLiveModel(input) {
    input = input || {};
    const replay = input.replay || {};
    const replayActive = Boolean(replay.active && Array.isArray(replay.frames) && replay.frames.length);
    const frameCount = replayActive ? replay.frames.length : 0;
    const frameIndex = replayActive ? Math.max(0, Math.min(Number(replay.frameIndex) || 0, frameCount - 1)) : -1;
    const frame = replayActive ? replay.frames[frameIndex] : null;
    const proj = (replayActive && frame && frame.project) ? frame.project : (input.project || {});
    const audit = !replayActive ? input.auditProcess : null;

    const rawFacts = Array.isArray(proj.facts) ? proj.facts : [];
    const rawById = new Map(rawFacts.map(f => [f.id, f]));
    const procFacts = Array.isArray(audit && audit.facts) ? audit.facts : [];
    const factMap = new Map();
    rawFacts.forEach(f => factMap.set(f.id, Object.assign({}, f)));
    procFacts.forEach(pf => {
      if (!replayActive || rawById.has(pf.id)) {
        factMap.set(pf.id, Object.assign({}, factMap.get(pf.id) || {}, pf));
      }
    });
    const facts = [...factMap.values()];
    const intents = Array.isArray(proj.intents) ? proj.intents : [];
    const intentById = new Map(intents.map(i => [i.id, i]));
    const serverStages = new Map((Array.isArray(audit && audit.stages) ? audit.stages : []).map(s => [s.id, s]));

    const stageInfo = {};
    STAGES.forEach(st => {
      const ss = serverStages.get(st.id);
      let factIds, intentIds, state;
      if (ss && !replayActive) {
        factIds = (ss.fact_ids || []).filter(id => factMap.has(id));
        factIds = uniq(factIds.concat(facts.filter(f => st.factTypes.includes(f.type)).map(f => f.id)));
        intentIds = uniq((ss.intent_ids || []).filter(id => intentById.has(id)).concat(intents.filter(i => st.intentTypes.includes(i.type)).map(i => i.id)));
        state = ss.state || 'not_recorded';
      } else {
        factIds = facts.filter(f => st.factTypes.includes(f.type)).map(f => f.id);
        intentIds = intents.filter(i => st.intentTypes.includes(i.type)).map(i => i.id);
        const relIntents = intentIds.map(id => intentById.get(id)).filter(Boolean);
        const running = relIntents.some(i => i.worker && !i.concluded_at);
        const pending = relIntents.some(i => !i.to_fact_id && !i.concluded_at);
        state = running ? 'running' : pending ? 'pending' : factIds.length ? 'recorded' : 'not_recorded';
        if (st.id === 'snapshot' && replayActive && frameIndex > 0 && state === 'not_recorded') state = 'recorded';
      }
      const relIntents = intentIds.map(id => intentById.get(id)).filter(Boolean);
      stageInfo[st.id] = {
        id: st.id, state, factIds, intentIds,
        facts: factIds.map(id => factMap.get(id)).filter(Boolean),
        intents: relIntents,
        counts: {
          facts: factIds.length,
          tasks: Math.max((ss && !replayActive && ss.counts && ss.counts.tasks) || 0, relIntents.length, intentIds.length),
          runs: (ss && !replayActive && ss.counts && ss.counts.runs) || 0,
        },
      };
    });

    // Outcome sets. Confirmed is strict: server finding_verified / findings list / runtime_verified only.
    const confirmedIds = new Set();
    const rejectedIds = new Set();
    const unresolvedIds = new Set();
    facts.forEach(f => {
      if (f.type === 'finding_verified') confirmedIds.add(f.id);
      if (!replayActive && f.verdict === 'runtime_verified' && (f.type === 'reproduction' || f.type === 'finding_record' || f.type === 'finding_verified')) {
        confirmedIds.add(f.id);
      }
    });
    if (audit && Array.isArray(audit.findings)) {
      audit.findings.forEach(item => (item.fact_ids || []).forEach(id => { if (factMap.has(id)) confirmedIds.add(id); }));
    }
    facts.forEach(f => {
      if (f.type === 'finding_dropped' || (f.type === 'finding_record' && (f.verdict === 'not_supported' || f.verdict === 'rejected'))) rejectedIds.add(f.id);
      const raw = rawById.get(f.id) || f;
      if (raw.status === 'false_positive') rejectedIds.add(f.id);
    });
    confirmedIds.forEach(id => rejectedIds.delete(id));
    facts.forEach(f => {
      const inReview = ['candidate_review', 'record_review'].some(sid => stageInfo[sid].factIds.includes(f.id));
      if ((f.type === 'coverage_gap' || (inReview && f.verdict === 'needs_validation')) && !confirmedIds.has(f.id) && !rejectedIds.has(f.id)) {
        unresolvedIds.add(f.id);
      }
    });

    const covCounts = (!replayActive && audit && audit.coverage_counts) || {};
    const deferredCov = ['deferred', 'pending', 'blocked', 'unknown'].reduce((n, k) => n + (Number(covCounts[k]) || 0), 0);
    const unresolvedCount = Math.max(unresolvedIds.size, deferredCov);

    const nodes = [];
    const hubVisible = Boolean(proj.project || audit || rawFacts.length || replayActive);
    nodes.push({
      id: 'kernel', title: '审计中枢', sub: replayActive
        ? clip(`${RUN_STATUS_LABEL[proj.project && proj.project.status] || (proj.project && proj.project.status) || '—'} · 子代理${(proj.subagents || []).length} · 事实${rawFacts.length}`, 28)
        : (input.hubSub ? clip(input.hubSub, 28) : (proj.project ? clip(`${proj.project.title || '审计'} · ${proj.project.status || 'active'}`, 24) : '等待项目数据')),
      group: 'control', shape: 'hub', cx: 0, cy: 0, w: 198, h: 74, visible: hubVisible || true, active: false, done: false,
      state: audit ? audit.run_status : (proj.project ? proj.project.status : 'ready'),
      metricsText: `运行状态 ${audit ? audit.run_status : (proj.project ? proj.project.status : '—')} · 覆盖 ${COVERAGE_LABELS[(audit && audit.coverage_state) || 'unknown'] || '未知'}`,
      factRefs: [],
    });

    STAGES.forEach(st => {
      const info = stageInfo[st.id];
      const [cx, cy] = polar(250, st.angle);
      const visible = !replayActive && input.showFullSkeleton ? true : (st.id === 'snapshot' ? (info.state !== 'not_recorded' || Boolean(audit && audit.registered) || (replayActive && frameIndex > 0)) : info.state !== 'not_recorded');
      const sk = input.showFullSkeleton && info.state === 'not_recorded';
      nodes.push({
        id: st.id, title: st.short, sub: `${STATE_LABEL[info.state] || info.state} · 事${info.counts.facts}/任${info.counts.tasks}`,
        group: st.diamond ? 'verify' : 'control', shape: st.diamond ? 'diamond' : 'rect',
        cx, cy, w: st.diamond ? 128 : 146, h: st.diamond ? 80 : 48,
        visible, skeleton: Boolean(sk), active: info.state === 'running', done: info.state === 'recorded', state: info.state,
        stageId: st.id, stageTitle: st.title,
        metricsText: `${st.title} · ${STATE_LABEL[info.state] || info.state} · 事实 ${info.counts.facts} · 任务 ${info.counts.tasks} · 运行 ${info.counts.runs}`,
        factRefs: info.facts.map(f => ({ id: f.id, title: factTitle(f), badge: f.verdict_label || f.type || '' })),
        intentIds: info.intentIds,
      });
    });

    const outcomeDefs = [
      { id: 'rejected', title: '误报归档', angle: 128, r: 472, count: rejectedIds.size, factSet: rejectedIds, owner: 'candidate_review', sub: '反证入负库' },
      { id: 'unresolved', title: '未决保留', angle: 158, r: 488, count: unresolvedCount, factSet: unresolvedIds, owner: stageInfo.candidate_review.state !== 'not_recorded' ? 'candidate_review' : 'record_review', sub: '缺口显式保留' },
      { id: 'confirmed', title: '确认入库', angle: 198, r: 472, count: confirmedIds.size, factSet: confirmedIds, owner: stageInfo.record_review.state !== 'not_recorded' ? 'record_review' : 'candidate_review', sub: '已验证发现' },
    ];
    outcomeDefs.forEach(o => {
      const [cx, cy] = polar(o.r, o.angle);
      const visible = o.count > 0;
      nodes.push({
        id: o.id, title: o.title, sub: `${o.sub} · ${o.count}`,
        group: o.id === 'confirmed' ? 'proof' : 'reject', shape: 'rect', cx, cy, w: 152, h: 48,
        visible, active: false, done: visible, state: visible ? 'recorded' : 'not_recorded',
        metricsText: `${o.title}：当前统计 ${o.count}（仅由对应记录驱动）`,
        factRefs: facts.filter(f => o.factSet.has(f.id)).map(f => ({ id: f.id, title: factTitle(f), badge: f.verdict_label || f.type || '' })),
      });
    });

    const byIdBeforeSat = Object.fromEntries(nodes.map(n => [n.id, n]));
    const rawSubagents = Array.isArray(proj.subagents) ? proj.subagents : (Array.isArray(input.subagents) ? input.subagents : []);
    const byStageSubs = {};
    rawSubagents.forEach(sa => {
      const sid = sa.stage_id;
      if (!sid || !byIdBeforeSat[sid] || !byIdBeforeSat[sid].visible || !byIdBeforeSat[sid].stageId) return;
      (byStageSubs[sid] = byStageSubs[sid] || []).push(sa);
    });
    const satEdges = [];
    STAGES.forEach(st => {
      const list = (byStageSubs[st.id] || []).slice().sort((a, b) => {
        const ar = a.state === 'running' ? 0 : 1, br = b.state === 'running' ? 0 : 1;
        return ar - br;
      });
      const shown = [];
      const seenRoles = new Set();
      list.forEach(sa => { if (shown.length < 2 && sa.role && !seenRoles.has(sa.role)) { shown.push(sa); seenRoles.add(sa.role); } });
      list.forEach(sa => { if (shown.length < 2 && !shown.includes(sa)) shown.push(sa); });
      shown.forEach((sa, i) => {
        const rSat = st.diamond ? 356 : (i === 0 ? 336 : 456);
        const degSat = st.diamond ? st.angle + (i === 0 ? -15 : 15) : st.angle;
        const [cx, cy] = polar(rSat, degSat);
        const stText = sa.state === 'running' ? '运行中' : (sa.state === 'completed' ? '完成' : (sa.state === 'failed' ? '失败' : (sa.state === 'timeout' ? '超时' : (sa.state === 'cancelled' ? '取消' : '—'))));
        const shortRole = sa.title || sa.role || '子代理';
        const nid = 'sat_' + sa.id;
        const nodeObj = {
          id: nid, title: shortRole, sub: `${stText} · ${sa.steps || 0}步`,
          group: 'subagent', shape: 'sat', cx, cy, x: cx - 52, y: cy - 16, w: 104, h: 32,
          visible: true, active: sa.state === 'running', done: sa.state === 'completed', state: sa.state,
          agentId: sa.id, agentState: sa.state, satForStage: st.id,
          metricsText: `${sa.mission || st.title} · 状态 ${stText} · 步数 ${sa.steps || 0} · Token ${sa.tokens || 0}${sa.summary ? ' · ' + clip(sa.summary, 90) : ''}`,
          factRefs: (sa.fact_ids || []).map(fid => factMap.get(fid)).filter(Boolean).map(f => ({ id: f.id, title: factTitle(f), badge: f.verdict_label || f.type || '' })),
        };
        nodes.push(nodeObj);
        satEdges.push(makeEdgeObj('e_' + nid, st.id, nid, 'sat'));
      });
      if (list.length > shown.length && byIdBeforeSat[st.id]) {
        byIdBeforeSat[st.id].sub += ` · +${list.length - shown.length}代理`;
      }
    });

    const edges = [];
    const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
    const visStages = STAGES.filter(st => byId[st.id].visible).map(st => st.id);
    for (let i = 0; i < visStages.length - 1; i++) {
      const from = visStages[i], to = visStages[i + 1];
      edges.push(Object.assign(makeEdgeObj(`flow_${from}_${to}`, from, to, to === 'report' ? 'confirm' : 'evidence'), { visible: true, active: byId[to].state === 'running' }));
    }
    outcomeDefs.forEach(o => {
      if (!byId[o.id].visible) return;
      const kind = o.id === 'confirmed' ? 'confirm' : 'reject';
      edges.push(Object.assign(makeEdgeObj(`edge_${o.owner}_${o.id}`, o.owner, o.id, kind), { visible: true, active: true }));
      if (o.id === 'confirmed' && o.owner !== 'record_review' && byId.record_review.visible) {
        edges.push(Object.assign(makeEdgeObj('edge_record_review_confirmed_extra', 'record_review', 'confirmed', 'confirm'), { visible: true, active: true }));
      }
    });

    satEdges.forEach(e => { e.visible = true; const a = byId[e.to]; e.active = Boolean(a && a.active); edges.push(e); });
    const visCount = nodes.filter(n => n.visible).length;
    const stageCount = nodes.filter(n => n.stageId && n.visible && !n.skeleton).length;
    const runStatus = audit ? audit.run_status : (proj.project ? proj.project.status : '—');
    let tag, text, clockText, progressPct;
    if (replayActive) {
      tag = `REPLAY ${frameIndex + 1}/${frameCount}`;
      text = `回放事实帧投影 · 已披露 ${stageCount}/8 阶段 · 确认 ${confirmedIds.size} · 未决 ${unresolvedCount}`;
      clockText = `回放帧 ${frameIndex + 1} / ${frameCount}`;
      progressPct = Math.round(((frameIndex + 1) / frameCount) * 100);
    } else {
      tag = `LIVE · ${RUN_STATUS_LABEL[runStatus] || runStatus || '—'} · 覆盖 ${COVERAGE_LABELS[(audit && audit.coverage_state) || 'unknown'] || '未知'}`;
      const skeletonNote = input.showFullSkeleton ? '（骨架预览，虚线未披露）' : '';
      text = audit
        ? `${skeletonNote} · 已披露 ${stageCount}/8 阶段 · 确认 ${confirmedIds.size} · 未决 ${unresolvedCount} · 误报 ${rejectedIds.size}`
        : '尚未读取到 scope 审计过程记录；可切其他视图查看图谱，或用上方模拟 A/B/C 预览。';
      clockText = `披露节点 ${visCount}/${nodes.length}`;
      progressPct = Math.round((stageCount / STAGES.length) * 100);
    }

    return finalizeGeometry({ mode: 'live', nodes, edges, summary: { tag, text, progressPct, clockText } });
  }

  // Simulated feed model (compact demo fixtures or full mock feed with frames[].view).
  function simNodeCatalog() {
    const center = { id: 'kernel', title: '审计中枢', sub: '快照 · Reason · Kernel', group: 'control', shape: 'hub', cx: 0, cy: 0, w: 198, h: 74 };
    const inner = [
      ['dispatch', -90, 'Dispatcher 调度', '租约 · 并发 · 预算', 'control', 'rect'],
      ['h_api', -50, 'Hunter · 授权', '路由 · 越权 · 归属', 'control', 'rect'],
      ['h_state', -10, 'Hunter · 并发', '事务 · 竞争 · 重放', 'control', 'rect'],
      ['h_proto', 30, 'Hunter · 协议', '写入权责 · 畸形响应', 'control', 'rect'],
      ['h_sandbox', 70, 'Hunter · 沙箱', '命令拼接 · 环境逃逸', 'control', 'rect'],
      ['h_evidence', 110, 'Hunter · 证据', '路径穿越 · 证据替换', 'control', 'rect'],
      ['ledger', 150, '候选 Ledger', 'Schema · 去重 · 最小包', 'verify', 'rect'],
      ['verifier', 190, '独立 Verifier', '新会话 · 以证伪为目标', 'verify', 'rect'],
      ['verdict', 230, '三态门', '闭合 / 驳回 / 未决', 'verify', 'diamond'],
    ].map(([id, angle, title, sub, group, shape]) => {
      const [cx, cy] = polar(250, angle);
      return { id, title, sub, group, shape, cx, cy, w: shape === 'diamond' ? 126 : 146, h: shape === 'diamond' ? 78 : 48 };
    });
    const outer = [
      ['critic', 248, 430, 'Critic 复核', '去重 · 定级 · 前置条件', 'verify', 'rect'],
      ['sandbox', 281, 430, '隔离沙箱', '只读挂载 · 无凭据', 'proof', 'rect'],
      ['oracle', 314, 430, '动态 Oracle', '正控制 + 负控制', 'proof', 'rect'],
      ['predicate', 347, 430, '谓词重算', '服务端重算', 'proof', 'diamond'],
      ['review', 20, 430, '独立 Review', '盲审 · 语义匹配', 'proof', 'rect'],
      ['confirmed', 53, 430, '确认入库', '三链齐备 · 确认漏洞', 'proof', 'rect'],
      ['report', 86, 430, '最终报告', '确认 · 未决 · 盲区', 'control', 'rect'],
      ['coverage', 116, 440, '覆盖账本', '已查边界 · 盲区', 'control', 'rect'],
      ['unresolved', 144, 455, '未决保留', '缺口记录 · 补证 ≤2', 'reject', 'rect'],
      ['rejected', 196, 460, '误报归档', '反证入负库', 'reject', 'rect'],
    ].map(([id, angle, r, title, sub, group, shape]) => {
      const [cx, cy] = polar(r, angle);
      return { id, title, sub, group, shape, cx, cy, w: shape === 'diamond' ? 132 : 152, h: shape === 'diamond' ? 82 : 48 };
    });
    return [center, ...inner, ...outer];
  }

  function simEdgeCatalog() {
    const es = [];
    ['h_api', 'h_state', 'h_proto', 'h_sandbox', 'h_evidence'].forEach(h => es.push(makeEdgeObj('d_' + h, 'dispatch', h, 'dispatch')));
    ['h_api', 'h_state', 'h_proto', 'h_sandbox', 'h_evidence'].forEach(h => es.push(makeEdgeObj('e_' + h + '_ledger', h, 'ledger', 'evidence')));
    es.push(makeEdgeObj('e_ledger_verifier', 'ledger', 'verifier', 'evidence'));
    es.push(makeEdgeObj('e_verifier_verdict', 'verifier', 'verdict', 'evidence'));
    es.push(makeEdgeObj('e_verdict_critic', 'verdict', 'critic', 'evidence'));
    es.push(makeEdgeObj('e_critic_coverage', 'critic', 'coverage', 'evidence'));
    es.push(makeEdgeObj('e_coverage_report', 'coverage', 'report', 'evidence'));
    es.push(makeEdgeObj('e_critic_sandbox', 'critic', 'sandbox', 'confirm'));
    es.push(makeEdgeObj('e_sandbox_oracle', 'sandbox', 'oracle', 'confirm'));
    es.push(makeEdgeObj('e_oracle_predicate', 'oracle', 'predicate', 'confirm'));
    es.push(makeEdgeObj('e_predicate_review', 'predicate', 'review', 'confirm'));
    es.push(makeEdgeObj('e_review_confirmed', 'review', 'confirmed', 'confirm'));
    es.push(makeEdgeObj('e_confirmed_report', 'confirmed', 'report', 'confirm'));
    es.push(makeEdgeObj('e_verdict_rejected', 'verdict', 'rejected', 'reject', [330, 208]));
    es.push(makeEdgeObj('e_verdict_unresolved', 'verdict', 'unresolved', 'reject', [390, 176]));
    es.push(makeEdgeObj('e_predicate_unresolved', 'predicate', 'unresolved', 'reject', [610, 62]));
    es.push(makeEdgeObj('e_unresolved_loop', 'unresolved', 'kernel', 'reject'));
    es.push(makeEdgeObj('e_rejected_archive', 'rejected', 'kernel', 'reject'));
    es.push(makeEdgeObj('e_review_unresolved', 'review', 'unresolved', 'reject'));
    es.push(makeEdgeObj('e_predicate_kernel', 'predicate', 'kernel', 'reject', [330, -32]));
    return es;
  }

  function buildSimModel(feed, index) {
    const frames = (feed && feed.frames) || [];
    if (!frames.length) throw new Error('模拟进度数据为空');
    const idx = Math.max(0, Math.min(Number(index) || 0, frames.length - 1));
    const st = frames[idx];
    const revealed = new Set(), revealedE = new Set();
    for (let i = 0; i <= idx; i++) {
      (frames[i].view && frames[i].view.r || []).forEach(x => revealed.add(x));
      (frames[i].view && frames[i].view.e || []).forEach(x => revealedE.add(x));
    }
    const focus = new Set((st.view && st.view.focus) || st.view && st.view.r || []);
    const activeE = new Set((st.view && st.view.e) || []);
    const m = st.metrics || {};
    const nodes = simNodeCatalog().map(n => {
      const vis = revealed.has(n.id);
      const dynamic = {
        kernel: `Token ${(m.tokens_total / 1000).toFixed(1)}k · 调用 ${m.model_calls} · 运行 ${m.active_runs}`,
        ledger: `原始候选 ${m.raw_candidates} → 去重 ${m.unique_candidates}`,
        verifier: `已驳回 ${m.rejected_count} · 未决 ${m.unresolved_count}`,
        verdict: `驳回 ${m.rejected_count} · 未决 ${m.unresolved_count} · 确认 ${m.confirmed_count}`,
        rejected: `已归档反证 ${m.rejected_count} 条`,
        unresolved: `当前未决 ${m.unresolved_count} 项`,
        oracle: `Oracle 已运行 ${m.oracle_runs} 次`,
        confirmed: `已确认漏洞 ${m.confirmed_count}`,
        coverage: `覆盖 ${m.covered_units} · 已结算 ${m.settled_units}`,
        report: `确认 ${m.confirmed_count} · 未决 ${m.unresolved_count} · 误报 ${m.rejected_count}`,
      }[n.id];
      return Object.assign({}, n, {
        visible: vis, active: focus.has(n.id), done: vis && !focus.has(n.id), skeleton: false,
        metricsText: dynamic || (n.title + ' · ' + n.sub), factRefs: [],
      });
    });
    const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
    const edges = simEdgeCatalog().map(e => {
      e.visible = revealedE.has(e.id) && byId[e.from].visible && byId[e.to].visible;
      e.active = e.visible && activeE.has(e.id);
      return e;
    });
    const label = feed.meta && feed.meta.variant ? feed.meta.variant : (feed.meta && feed.meta.project_id) || 'demo';
    return finalizeGeometry({
      mode: 'sim',
      nodes, edges,
      summary: {
        tag: `SIMULATION · ${st.stage_title} · ${st.clock}`,
        text: st.summary,
        progressPct: st.progress_pct != null ? st.progress_pct : Math.round((idx / (frames.length - 1)) * 100),
        clockText: `${st.clock} / ${st.total_clock}`,
      },
      simVariant: label,
    });
  }

  function ensureStyles() {
    if (typeof document === 'undefined' || document.getElementById('linen-radial-styles')) return;
    const style = document.createElement('style');
    style.id = 'linen-radial-styles';
    style.textContent = `
.lar-root{position:relative;width:100%;height:100%;overflow:hidden;background:radial-gradient(ellipse at 50% 46%,#f0f3e8 0%,#e6ebda 62%,#dce4cf 100%);font-family:"Yuanti SC","PingFang SC","Hiragino Sans GB",sans-serif;color:#1f3528;user-select:none}
.lar-root [hidden]{display:none!important}
.lar-svg{display:block;width:100%;height:100%;cursor:grab;touch-action:none}
.lar-svg.lar-dragging{cursor:grabbing}
.lar-hud{position:absolute;top:12px;left:12px;z-index:5;display:flex;flex-wrap:wrap;align-items:center;gap:4px;padding:4px;border-radius:10px;background:#f1f4ea;border:2px solid #245c3c;box-shadow:2px 3px 0 rgba(36,92,60,.14);max-width:calc(100% - 24px)}
.lar-btn{min-height:32px;padding:4px 10px;border-radius:7px;border:1.5px solid transparent;background:transparent;color:#245c3c;font:600 12px/1.2 "PingFang SC",sans-serif;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:4px}
.lar-btn:hover{background:#dfead6;border-color:#5f876d}
.lar-btn:focus-visible{outline:2px solid #173f29;outline-offset:1px}
.lar-btn[aria-pressed="true"]{background:#d2e6c9;color:#173f29;border-color:#245c3c}
.lar-btn.lar-primary{background:#245c3c;color:#f2f6ec;border-color:#173f29}
.lar-btn.lar-primary:hover{background:#173f29}
.lar-btn:disabled{opacity:.35;cursor:not-allowed}
.lar-badge{position:absolute;top:14px;right:14px;z-index:5;padding:5px 10px;border-radius:7px;border:2px solid #245c3c;background:#eef4e7;color:#173f29;font:700 11px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.04em}
.lar-badge[data-sim="true"]{background:#f6ecd2;border-color:#8a641c;color:#5d3f08}
.lar-legend{position:absolute;left:12px;top:60px;z-index:4;display:flex;gap:10px;padding:5px 9px;border-radius:8px;background:rgba(241,244,234,.88);border:1.5px solid #245c3c;font-size:11px;color:#173f29;pointer-events:none}
.lar-legend i{display:inline-block;width:16px;height:0;border-top:2.5px solid #245c3c;vertical-align:middle;margin-right:4px}
.lar-legend i.dash{border-top-style:dashed}
.lar-zoom{position:absolute;right:12px;bottom:64px;z-index:5;display:flex;gap:3px;padding:3px;border-radius:9px;background:#f1f4ea;border:2px solid #245c3c}
.lar-timeline{position:absolute;left:50%;bottom:58px;transform:translateX(-50%);z-index:5;width:min(600px,calc(100% - 24px));display:flex;align-items:center;gap:10px;padding:5px 11px;border-radius:10px;background:#f1f4ea;border:2px solid #245c3c;font:11px ui-monospace,SFMono-Regular,Menlo,monospace;color:#173f29}
.lar-timeline[hidden]{display:none}
.lar-timeline input{flex:1;min-width:0;height:24px;accent-color:#245c3c;cursor:pointer}
.lar-status{position:absolute;left:50%;bottom:10px;transform:translateX(-50%);z-index:5;max-width:calc(100% - 24px);padding:7px 13px;border-radius:10px;background:#f1f4ea;border:2px solid #245c3c;box-shadow:2px 3px 0 rgba(36,92,60,.14);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none}
.lar-status b{color:#245c3c;font:700 11px ui-monospace,SFMono-Regular,Menlo,monospace;margin-right:8px}
.lar-drawer{position:absolute;right:12px;top:58px;z-index:6;width:min(310px,calc(100% - 24px));max-height:calc(100% - 150px);display:flex;flex-direction:column;border-radius:11px;background:#f4f7ef;border:2px solid #245c3c;box-shadow:3px 5px 0 rgba(36,92,60,.16);overflow:hidden}
.lar-drawer[hidden]{display:none}
.lar-drawer-h{display:flex;align-items:flex-start;justify-content:space-between;gap:8px;padding:10px 12px;border-bottom:1.5px solid #b9cdb0}
.lar-drawer-h h4{margin:0;font-size:14px;color:#173f29}
.lar-drawer-meta{margin:0;padding:8px 12px;font-size:11.5px;color:#3f654c;border-bottom:1px solid #d4e0cc}
.lar-facts{list-style:none;margin:0;padding:8px;display:flex;flex-direction:column;gap:5px;overflow-y:auto}
.lar-facts button{width:100%;text-align:left;border:1.5px solid #c4d5b8;border-radius:7px;background:#eef4e7;padding:7px 9px;cursor:pointer;font:12px/1.4 "PingFang SC",sans-serif;color:#1f3528}
.lar-facts button:hover{border-color:#245c3c;background:#e1eed9}
.lar-facts small{display:block;margin-top:3px;color:#4f715b;font-size:10.5px}
.lar-empty{padding:12px;font-size:12px;color:#4f715b}
.lar-edge.sat{stroke:#5f876d;stroke-width:1.6;stroke-dasharray:3 5}
.lar-card.sat-card{fill:#f6f9f2;stroke:#3f7553;stroke-width:1.8}
.lar-node.active .sat-card{fill:#d7ebd0;stroke:#173f29;stroke-width:2.6}
.lar-node.is-err .sat-card{stroke:#a8382b;stroke-dasharray:4 3}
.lar-node.is-warn .sat-card{stroke:#9c6d14;stroke-dasharray:4 3}
.lar-nt-sat{fill:#1f3528;font-size:11px;font-weight:700}
.lar-ns-sat{fill:#486652;font-size:10px}
/* SVG sketch elements */
.lar-orbit{fill:none;stroke:#4d7f5e;stroke-width:1.2;stroke-dasharray:3 9;opacity:.2;transition:opacity .3s}
.lar-spoke{fill:none;stroke:#3f7553;stroke-width:1.4;stroke-linecap:round;stroke-dasharray:2 8;transition:opacity .25s}
.lar-edge{fill:none;stroke:#245c3c;stroke-width:2.6;stroke-linecap:round;transition:stroke-width .2s}
.lar-edge.evidence{stroke-dasharray:10 10}
.lar-edge.reject{stroke-dasharray:5 8}
.lar-edge.confirm{stroke-width:3}
.lar-eg{transition:opacity .25s}
.lar-eg.active .lar-edge{stroke:#173f29;stroke-width:4}
.lar-node{cursor:pointer;transition:opacity .28s ease,transform .32s ease;transform-box:fill-box;transform-origin:center}
.lar-node.is-hidden{opacity:0!important;transform:scale(.8);pointer-events:none}
.lar-node.is-skel .lar-card{stroke-dasharray:5 4;fill:#eef3e7}
.lar-card{fill:#f1f4ea;stroke:#245c3c;stroke-width:2.6}
.lar-shadow{fill:rgba(36,92,60,.12);stroke:none}
.lar-sdot{fill:#f1f4ea;stroke:#245c3c;stroke-width:1.4}
.lar-sdot.done{fill:#245c3c}
.lar-nt{fill:#1f3528;font-size:13px;font-weight:700}
.lar-ns{fill:#486652;font-size:10.5px}
.lar-dt{fill:#1f3528;font-size:13px;font-weight:700}
.lar-ht{fill:#173f29;font-size:19px;font-weight:700}
.lar-hs{fill:#245c3c;font:11px ui-monospace,Menlo,monospace}
.lar-node.active .lar-card,.lar-node.active .lar-dcard{fill:#cfe6c6;stroke:#173f29;stroke-width:3.4}
.lar-node.selected .lar-card,.lar-node.selected .lar-dcard{fill:#cde4c4;stroke:#173f29;stroke-width:3.2}
.lar-node.neighbor .lar-card,.lar-node.neighbor .lar-dcard{stroke:#173f29;stroke-width:2.9}
.lar-node.dimmed{opacity:.24}
@media (max-width:640px){.lar-legend{display:none}.lar-zoom{bottom:104px}.lar-drawer{top:104px;max-height:44%}}
@media (prefers-reduced-motion:reduce){.lar-node,.lar-eg,.lar-spoke,.lar-edge{transition:none!important}}
`;
    document.head.appendChild(style);
  }

  function svgEl(tag, attrs, parent) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) for (const k of Object.keys(attrs)) el.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(el);
    return el;
  }

  function mount(container, hooks) {
    if (typeof document === 'undefined') throw new Error('mount requires browser DOM');
    hooks = hooks || {};
    ensureStyles();
    const uid = 'lar-' + (++instanceSeq);
    container.innerHTML = '';
    const rootEl = document.createElement('div');
    rootEl.className = 'lar-root';
    rootEl.innerHTML = `
      <svg class="lar-svg" role="img" aria-label="渐进披露审计网状图">
        <defs>
          <filter id="${uid}-ink" x="-15%" y="-25%" width="130%" height="150%" color-interpolation-filters="sRGB">
            <feTurbulence type="fractalNoise" baseFrequency="0.04" numOctaves="2" seed="11" result="noise"/>
            <feDisplacementMap in="SourceGraphic" in2="noise" scale="1.6" xChannelSelector="R" yChannelSelector="G"/>
          </filter>
          <filter id="${uid}-edge" x="-10%" y="-10%" width="120%" height="120%" color-interpolation-filters="sRGB">
            <feTurbulence type="fractalNoise" baseFrequency="0.02" numOctaves="2" seed="4" result="noise"/>
            <feDisplacementMap in="SourceGraphic" in2="noise" scale="1.3" xChannelSelector="R" yChannelSelector="G"/>
          </filter>
        </defs>
        <g class="lar-viewport">
          <g class="lar-orbits"></g>
          <g class="lar-spokes"></g>
          <g class="lar-edges"></g>
          <g class="lar-nodes"></g>
        </g>
      </svg>
      <div class="lar-hud" role="toolbar" aria-label="网状审计图控制">
        <button type="button" class="lar-btn" data-lar-mode="live" aria-pressed="true">实时</button>
        <button type="button" class="lar-btn" data-lar-mode="replay" aria-pressed="false" title="按真实事件账本回放累计投影">回放</button>
        <button type="button" class="lar-btn" data-lar-sim="sim_a" aria-pressed="false" title="模拟：Oracle 通过">模拟 A</button>
        <button type="button" class="lar-btn" data-lar-sim="sim_b" aria-pressed="false" title="模拟：Oracle 正控失败回退">模拟 B</button>
        <button type="button" class="lar-btn" data-lar-sim="sim_c" aria-pressed="false" title="模拟：负控污染判 invalid">模拟 C</button>
        <span data-lar-sim-controls hidden style="display:inline-flex;align-items:center;gap:2px">
          <button type="button" class="lar-btn lar-primary" data-lar-act="play" aria-label="播放或暂停模拟进度">播放</button>
          <button type="button" class="lar-btn" data-lar-act="prev" aria-label="上一帧">上帧</button>
          <button type="button" class="lar-btn" data-lar-act="next" aria-label="下一帧">下帧</button>
          <button type="button" class="lar-btn" data-lar-act="reset" aria-label="重置模拟">重置</button>
          <button type="button" class="lar-btn" data-lar-act="speed" title="播放速度">1×</button>
        </span>
        <button type="button" class="lar-btn" data-lar-act="skeleton" aria-pressed="false" title="实时模式下预览全部阶段骨架">骨架预览</button>
        <button type="button" class="lar-btn" data-lar-act="fit" title="适配当前可见节点">适配</button>
      </div>
      <div class="lar-badge" data-sim="false">LIVE</div>
      <div class="lar-legend" aria-hidden="true"><span><i></i>流转/确认</span><span><i class="dash"></i>证据/反证虚线</span></div>
      <div class="lar-zoom">
        <button type="button" class="lar-btn" data-lar-act="zoom-out" aria-label="缩小">−</button>
        <button type="button" class="lar-btn" data-lar-act="zoom-in" aria-label="放大">+</button>
      </div>
      <div class="lar-timeline" hidden>
        <span class="lar-tl-clock">00:00</span>
        <input type="range" min="0" value="0" step="1" aria-label="模拟审计进度时间轴">
        <span class="lar-tl-pct">0%</span>
      </div>
      <div class="lar-status" aria-live="polite"><b></b><span></span></div>
      <div class="lar-drawer" hidden role="region" aria-label="节点关联记录">
        <div class="lar-drawer-h"><h4></h4><button type="button" class="lar-btn" data-lar-act="close-drawer" aria-label="关闭节点详情">×</button></div>
        <p class="lar-drawer-meta"></p>
        <ul class="lar-facts"></ul>
        <div class="lar-empty" hidden></div>
      </div>
    `;
    container.appendChild(rootEl);

    const $ = sel => rootEl.querySelector(sel);
    const $$ = sel => [...rootEl.querySelectorAll(sel)];
    const svg = $('.lar-svg'), viewport = $('.lar-viewport');
    const orbitLayer = $('.lar-orbits'), spokeLayer = $('.lar-spokes'), edgeLayer = $('.lar-edges'), nodeLayer = $('.lar-nodes');
    const edgesG = svg.querySelector('.lar-edges');
    edgesG.setAttribute('filter', `url(#${uid}-edge)`);
    const orbitInner = svgEl('circle', { cx: 0, cy: 0, r: 250, class: 'lar-orbit' }, orbitLayer);
    const orbitOuter = svgEl('circle', { cx: 0, cy: 0, r: 478, class: 'lar-orbit' }, orbitLayer);
    const orbitMid = svgEl('circle', { cx: 0, cy: 0, r: 396, class: 'lar-orbit' }, orbitLayer);
    svgEl('circle', { cx: 0, cy: 0, r: 64, class: 'lar-orbit' }, orbitLayer);

    const SIM_URLS = {
      sim_a: '/static/demo/audit-radial-sim-a.json',
      sim_b: '/static/demo/audit-radial-sim-b.json',
      sim_c: '/static/demo/audit-radial-sim-c.json',
    };
    const feedCache = {};
    const nodeEls = {}, edgeEls = {}, spokeEls = {};

    const state = {
      mode: 'live', simKey: 'sim_a', simIndex: 0, simPlaying: false, simTimer: null, speed: 1,
      showSkeleton: false, selectedId: null, model: null, livePayload: {}, replayIndex: 0, replayFrames: [], replayLoading: false,
      transform: { x: 0, y: 0, k: 1 }, lastCamKey: '', lastRenderSig: '', destroyed: false,
    };
    let camAnim = null;

    function currentModel() {
      if (state.mode === 'live') return buildLiveModel(Object.assign({}, state.livePayload, { showFullSkeleton: state.showSkeleton }));
      if (state.mode === 'replay') {
        if (!state.replayFrames.length) return null;
        const rep = { active: true, frames: state.replayFrames, frameIndex: state.replayIndex };
        return buildLiveModel(Object.assign({}, state.livePayload, { replay: rep, showFullSkeleton: false }));
      }
      const feed = feedCache[state.simKey];
      if (!feed) return null;
      return buildSimModel(feed, state.simIndex);
    }

    function rebuildDomFor(model) {
      const key = model.mode + ':' + model.nodes.map(n => n.id).join(',') + '|' + model.edges.map(e => e.id).join(',');
      if (nodeLayer.dataset.structKey === key) return;
      nodeLayer.dataset.structKey = key;
      nodeLayer.innerHTML = ''; edgeLayer.innerHTML = ''; spokeLayer.innerHTML = '';
      for (const k of Object.keys(nodeEls)) delete nodeEls[k];
      for (const k of Object.keys(edgeEls)) delete edgeEls[k];
      for (const k of Object.keys(spokeEls)) delete spokeEls[k];

      model.nodes.filter(n => n.id !== 'kernel' && n.shape !== 'sat').forEach(n => {
        spokeEls[n.id] = svgEl('path', { class: 'lar-spoke', opacity: '0.22' }, spokeLayer);
      });
      model.edges.forEach(e => {
        const g = svgEl('g', { class: 'lar-eg' }, edgeLayer);
        svgEl('path', { d: e.d, class: 'lar-edge ' + e.kind }, g);
        edgeEls[e.id] = g;
      });
      model.nodes.forEach(n => {
        const g = svgEl('g', { class: 'lar-node', 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': n.title }, nodeLayer);
        const tEl = svgEl('title', {}, g); tEl.textContent = n.title + ' · ' + n.sub;
        if (n.shape === 'hub') {
          svgEl('rect', { x: n.cx - 118, y: n.cy - 48, width: 236, height: 96, rx: 44, class: 'lar-card' }, g);
          svgEl('rect', { x: n.cx - 108, y: n.cy - 39, width: 216, height: 78, rx: 36, fill: 'none', stroke: '#5f876d', 'stroke-width': '1.6', 'stroke-dasharray': '5 5' }, g);
          const t = svgEl('text', { x: n.cx, y: n.cy - 2, 'text-anchor': 'middle', class: 'lar-ht' }, g); t.textContent = n.title;
          const s = svgEl('text', { x: n.cx, y: n.cy + 21, 'text-anchor': 'middle', class: 'lar-hs' }, g); s.textContent = n.sub;
        } else if (n.shape === 'diamond') {
          svgEl('polygon', { points: `${n.cx},${n.y} ${n.x + n.w},${n.cy} ${n.cx},${n.y + n.h} ${n.x},${n.cy}`, class: 'lar-card', filter: `url(#${uid}-ink)` }, g);
          const t = svgEl('text', { x: n.cx, y: n.cy + 5, 'text-anchor': 'middle', class: 'lar-dt' }, g); t.textContent = n.title;
        } else if (n.shape === 'sat') {
          svgEl('rect', { x: n.x, y: n.y, width: n.w, height: n.h, rx: 8, class: 'lar-card sat-card', filter: `url(#${uid}-ink)` }, g);
          svgEl('circle', { cx: n.x + 11, cy: n.cy, r: 3.2, class: 'lar-sdot' }, g);
          const t = svgEl('text', { x: n.x + 19, y: n.cy - 1, class: 'lar-nt lar-nt-sat' }, g); t.textContent = n.title;
          const s = svgEl('text', { x: n.x + 19, y: n.cy + 11, class: 'lar-ns lar-ns-sat' }, g); s.textContent = n.sub;
        } else {
          svgEl('rect', { x: n.x, y: n.y, width: n.w, height: n.h, rx: 8, class: 'lar-shadow', transform: 'translate(2.5 3)' }, g);
          svgEl('rect', { x: n.x, y: n.y, width: n.w, height: n.h, rx: 8, class: 'lar-card', filter: `url(#${uid}-ink)` }, g);
          svgEl('circle', { cx: n.x + 14, cy: n.y + 17, r: 3.6, class: 'lar-sdot' }, g);
          const t = svgEl('text', { x: n.x + 23, y: n.y + 21, class: 'lar-nt' }, g); t.textContent = n.title;
          const s = svgEl('text', { x: n.x + 14, y: n.y + 38, class: 'lar-ns' }, g); s.textContent = n.sub;
        }
        g.addEventListener('click', () => {
          state.selectedId = state.selectedId === n.id ? null : n.id;
          render(true);
        });
        g.addEventListener('keydown', ev => {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); state.selectedId = state.selectedId === n.id ? null : n.id; render(true); }
        });
        nodeEls[n.id] = g;
      });
    }

    function neighbors(id, model) {
      const visEdges = model.edges.filter(e => e.visible);
      if (id === 'kernel') return new Set(model.nodes.filter(n => n.visible).map(n => n.id));
      const s = new Set([id]);
      visEdges.forEach(e => { if (e.from === id) s.add(e.to); if (e.to === id) s.add(e.from); });
      return s;
    }

    function cameraTargetFor(model) {
      const w = container.clientWidth || 800, h = container.clientHeight || 600;
      svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
      const vis = model.nodes.filter(n => n.visible);
      let minX = -120, minY = -70, maxX = 120, maxY = 70;
      vis.forEach(n => {
        minX = Math.min(minX, n.cx - n.w / 2 - 70); maxX = Math.max(maxX, n.cx + n.w / 2 + 70);
        minY = Math.min(minY, n.cy - n.h / 2 - 60); maxY = Math.max(maxY, n.cy + n.h / 2 + 60);
      });
      const bw = Math.max(280, maxX - minX), bh = Math.max(180, maxY - minY);
      const topPad = 78, botPad = (model.mode === 'sim' || state.mode === 'replay') ? 120 : 80;
      const k = Math.max(0.35, Math.min(w < 640 ? 0.88 : 1.05, Math.min((w - 36) / bw, (h - topPad - botPad) / bh)));
      const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
      return { k, x: w / 2 - cx * k, y: (topPad + (h - botPad)) / 2 - cy * k };
    }

    function applyTransform() {
      const { x, y, k } = state.transform;
      viewport.setAttribute('transform', `translate(${x} ${y}) scale(${k})`);
    }

    function animateCamera(target) {
      const camKey = `${target.x.toFixed(1)}:${target.y.toFixed(1)}:${target.k.toFixed(3)}`;
      if (camKey === state.lastCamKey) return;
      state.lastCamKey = camKey;
      if (camAnim) cancelAnimationFrame(camAnim);
      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        state.transform = Object.assign({}, target); applyTransform(); return;
      }
      const from = Object.assign({}, state.transform), t0 = performance.now();
      function tick(now) {
        const p = Math.min(1, (now - t0) / 360), e = 1 - Math.pow(1 - p, 3);
        state.transform = { x: from.x + (target.x - from.x) * e, y: from.y + (target.y - from.y) * e, k: from.k + (target.k - from.k) * e };
        applyTransform();
        if (p < 1) camAnim = requestAnimationFrame(tick); else camAnim = null;
      }
      camAnim = requestAnimationFrame(tick);
    }

    function renderDrawer(model) {
      const drawer = $('.lar-drawer');
      const node = model.nodes.find(n => n.id === state.selectedId && n.visible);
      if (!node) { drawer.hidden = true; state.selectedId = null; return; }
      drawer.hidden = false;
      $('.lar-drawer-h h4').textContent = node.title;
      $('.lar-drawer-meta').textContent = node.metricsText || node.sub;
      const ul = $('.lar-facts'), empty = $('.lar-empty');
      ul.innerHTML = '';
      if (node.agentId && hooks.onInspectAgent) {
        const li = document.createElement('li'), b = document.createElement('button');
        b.type = 'button';
        const span = document.createElement('span'); span.textContent = '查看子代理详情与 Loop 轨迹 →';
        b.appendChild(span);
        b.style.borderColor = '#245c3c'; b.style.fontWeight = '700';
        b.addEventListener('click', () => { hooks.onInspectAgent(node.agentId); state.selectedId = null; render(false); });
        li.appendChild(b); ul.appendChild(li);
      }
      const refs = node.factRefs || [];
      refs.forEach(ref => {
        const li = document.createElement('li'), b = document.createElement('button');
        b.type = 'button';
        const span = document.createElement('span'); span.textContent = ref.title;
        const small = document.createElement('small'); small.textContent = `${ref.id}${ref.badge ? ' · ' + ref.badge : ''}`;
        b.appendChild(span); b.appendChild(small);
        b.addEventListener('click', () => { if (hooks.onOpenFact) hooks.onOpenFact(ref.id); state.selectedId = null; render(false); });
        li.appendChild(b); ul.appendChild(li);
      });
      if (node.id === 'kernel' && model.mode === 'live' && state.livePayload.project) {
        const projectsFacts = (state.livePayload.project.facts || []).slice(0, 12);
        projectsFacts.forEach(f => {
          const li = document.createElement('li'), b = document.createElement('button');
          b.type = 'button';
          const span = document.createElement('span'); span.textContent = f.display_title || clip(f.description, 42) || f.id;
          const small = document.createElement('small'); small.textContent = `${f.id} · ${f.type || 'fact'}`;
          b.appendChild(span); b.appendChild(small);
          b.addEventListener('click', () => { if (hooks.onOpenFact) hooks.onOpenFact(f.id); state.selectedId = null; render(false); });
          li.appendChild(b); ul.appendChild(li);
        });
      }
      const totalItems = ul.childElementCount;
      empty.hidden = totalItems > 0;
      empty.textContent = model.mode === 'sim' ? '模拟节点：指标随当前帧更新；事实明细请切回实时项目查看。' : '该节点在当前阶段暂无关联事实记录。';
    }

    function render(moveCamera) {
      if (state.destroyed) return;
      const model = currentModel();
      state.model = model;
      const simControls = rootEl.querySelector('[data-lar-sim-controls]');
      const timeline = $('.lar-timeline'), skeletonBtn = rootEl.querySelector('[data-lar-act="skeleton"]');
      const isFrameMode = state.mode === 'sim' || state.mode === 'replay';
      if (!model) {
        const isRep = state.mode === 'replay';
        const msg = state.simError
          ? `${isRep ? '回放' : '模拟'}数据加载失败：${state.simError}`
          : (isRep ? (state.replayLoading ? '正在从事件账本折叠回放帧…' : '当前运行暂无回放帧（请先开始一次审计）。') : '正在加载模拟进度数据…');
        $('.lar-status b').textContent = isRep ? 'REPLAY' : 'SIMULATION';
        $('.lar-status span').textContent = msg;
        $('.lar-badge').setAttribute('data-sim', isRep ? 'false' : 'true');
        $('.lar-badge').textContent = isRep ? 'REPLAY' : 'SIMULATION';
        simControls.hidden = !isFrameMode; simControls.style.display = isFrameMode ? 'inline-flex' : 'none';
        timeline.hidden = !isFrameMode;
        skeletonBtn.style.display = 'none';
        return;
      }
      rebuildDomFor(model);
      const visEdges = model.edges.filter(e => e.visible);
      const near = state.selectedId ? neighbors(state.selectedId, model) : null;

      model.nodes.forEach(n => {
        const g = nodeEls[n.id];
        if (!g) return;
        g.classList.toggle('is-hidden', !n.visible);
        g.classList.toggle('is-skel', Boolean(n.skeleton));
        g.classList.toggle('active', Boolean(n.active && !n.skeleton));
        g.classList.toggle('selected', state.selectedId === n.id);
        g.classList.toggle('neighbor', Boolean(near && near.has(n.id) && state.selectedId !== n.id));
        g.classList.toggle('dimmed', Boolean(near && !near.has(n.id)));
        g.classList.toggle('is-err', n.agentState === 'failed' || n.agentState === 'cancelled');
        g.classList.toggle('is-warn', n.agentState === 'timeout');
        g.setAttribute('tabindex', n.visible ? '0' : '-1');
        g.setAttribute('aria-hidden', n.visible ? 'false' : 'true');
        const dot = g.querySelector('.lar-sdot');
        if (dot) dot.classList.toggle('done', Boolean(n.done || n.active));
        const subEl = g.querySelector('.lar-ns');
        if (subEl && n.shape !== 'diamond') subEl.textContent = n.sub;
        const hsEl = g.querySelector('.lar-hs');
        if (hsEl) hsEl.textContent = n.sub;
        const htEl = g.querySelector('.lar-ht');
        if (htEl) htEl.textContent = n.title;
      });

      model.edges.forEach(e => {
        const g = edgeEls[e.id];
        if (!g) return;
        const touch = Boolean(near && (e.from === state.selectedId || e.to === state.selectedId));
        let op = e.visible ? (e.active ? 1 : (model.mode === 'sim' ? 0.62 : 0.72)) : 0;
        if (e.visible && near) op = touch ? 1 : 0.08;
        g.style.opacity = String(op);
        g.style.pointerEvents = e.visible ? '' : 'none';
        g.classList.toggle('active', Boolean(e.visible && (e.active || touch)));
      });

      model.nodes.filter(n => n.id !== 'kernel' && n.shape !== 'sat').forEach(n => {
        const sp = spokeEls[n.id];
        if (!sp) return;
        const hasEdge = model.edges.some(e => e.visible && (e.from === n.id || e.to === n.id));
        sp.setAttribute('d', (() => {
          const hub = model.nodes[0], hubEnd = boxEdge(hub, n.cx, n.cy, 2), nEnd = boxEdge(n, 0, 0, 2);
          const mx = n.cx * 0.5 - n.cy * 0.05, my = n.cy * 0.5 + n.cx * 0.05;
          return `M${hubEnd[0].toFixed(1)} ${hubEnd[1].toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${nEnd[0].toFixed(1)} ${nEnd[1].toFixed(1)}`;
        })());
        sp.style.opacity = n.visible && !hasEdge ? '0.55' : (n.visible ? (n.active ? '0.8' : '0.22') : '0');
      });

      orbitInner.style.opacity = (state.mode === 'sim' && state.simIndex === 0) || (state.mode === 'replay' && state.replayIndex === 0) ? '0' : '.2';
      orbitMid.style.opacity = model.nodes.some(n => n.visible && n.shape === 'sat') ? '.14' : '0';
      orbitOuter.style.opacity = model.nodes.some(n => n.visible && Math.hypot(n.cx, n.cy) > 300) ? '.2' : '0';

      $('.lar-status b').textContent = state.selectedId ? 'NODE' : model.summary.tag;
      $('.lar-status span').textContent = state.selectedId
        ? (() => { const n = model.nodes.find(x => x.id === state.selectedId); return n ? `${n.title} · ${n.metricsText}` : model.summary.text; })()
        : model.summary.text;

      const badge = $('.lar-badge');
      badge.setAttribute('data-sim', model.mode === 'sim' ? 'true' : 'false');
      badge.textContent = model.mode === 'sim' ? `SIMULATION · ${{ sim_a: 'A', sim_b: 'B', sim_c: 'C' }[state.simKey]}` : ((state.mode === 'replay' || (state.livePayload.replay && state.livePayload.replay.active)) ? 'REPLAY' : 'LIVE');

      $$('[data-lar-mode="live"]').forEach(b => b.setAttribute('aria-pressed', state.mode === 'live' ? 'true' : 'false'));
      $$('[data-lar-mode="replay"]').forEach(b => b.setAttribute('aria-pressed', state.mode === 'replay' ? 'true' : 'false'));
      $$('[data-lar-sim]').forEach(b => b.setAttribute('aria-pressed', b.dataset.larSim === state.simKey && state.mode === 'sim' ? 'true' : 'false'));
      simControls.hidden = !isFrameMode;
      simControls.style.display = isFrameMode ? 'inline-flex' : 'none';
      timeline.hidden = !isFrameMode;
      skeletonBtn.style.display = state.mode === 'live' ? 'inline-flex' : 'none';
      skeletonBtn.setAttribute('aria-pressed', state.showSkeleton ? 'true' : 'false');

      if (isFrameMode) {
        const isReplay = state.mode === 'replay';
        const count = isReplay ? state.replayFrames.length : (((feedCache[state.simKey] || {}).frames) || []).length;
        const curIdx = isReplay ? state.replayIndex : state.simIndex;
        $('.lar-tl-clock').textContent = model.summary.clockText;
        $('.lar-tl-pct').textContent = model.summary.progressPct + '%';
        const range = timeline.querySelector('input');
        range.max = String(Math.max(0, count - 1));
        range.value = String(curIdx);
        const prevBtn = rootEl.querySelector('[data-lar-act="prev"]'), nextBtn = rootEl.querySelector('[data-lar-act="next"]');
        if (prevBtn) prevBtn.disabled = curIdx <= 0 || count === 0;
        if (nextBtn) nextBtn.disabled = curIdx >= count - 1 || count === 0;
        const playBtn = rootEl.querySelector('[data-lar-act="play"]');
        if (playBtn) playBtn.textContent = state.simPlaying ? '暂停' : (curIdx >= count - 1 ? '重播' : '播放');
        $('.lar-hud [data-lar-act="speed"]').textContent = state.speed + '×';
      }

      renderDrawer(model);
      if (moveCamera !== false) animateCamera(cameraTargetFor(model));
      else if (!state.lastRenderSig) { state.transform = cameraTargetFor(model); applyTransform(); state.lastCamKey = 'init'; }
      state.lastRenderSig = JSON.stringify([model.mode, model.nodes.map(n => [n.id, n.visible, n.state, n.sub]), model.summary.text, state.selectedId]);
    }

    function stopSimPlay() {
      state.simPlaying = false;
      if (state.simTimer) { clearTimeout(state.simTimer); state.simTimer = null; }
    }
    function frameCount() {
      if (state.mode === 'replay') return state.replayFrames.length;
      const feed = feedCache[state.simKey];
      return feed && feed.frames ? feed.frames.length : 0;
    }
    function getFrameIdx() { return state.mode === 'replay' ? state.replayIndex : state.simIndex; }
    function setFrameIdx(v) { if (state.mode === 'replay') state.replayIndex = v; else state.simIndex = v; }

    function simDelay() {
      if (state.mode === 'replay') {
        const f = state.replayFrames, i = state.replayIndex;
        const cur = f[i], nxt = f[i + 1];
        if (!cur) return 500 / state.speed;
        const dt = nxt ? Math.max(350, nxt.t_ms - cur.t_ms) : 900;
        return Math.max(300, Math.min(1150, dt * 0.6)) / state.speed;
      }
      const feed = feedCache[state.simKey];
      const cur = feed.frames[state.simIndex], nxt = feed.frames[state.simIndex + 1];
      const dt = nxt ? Math.max(500, nxt.t_ms - cur.t_ms) : 1000;
      return Math.max(380, Math.min(1200, dt * 0.03)) / state.speed;
    }
    function scheduleSimPlay() {
      if (state.simTimer) clearTimeout(state.simTimer);
      state.simTimer = setTimeout(() => {
        const count = frameCount();
        if (state.mode !== 'sim' && state.mode !== 'replay') { stopSimPlay(); return; }
        if (!count || state.simIndex >= count - 1 && state.mode !== 'replay') { stopSimPlay(); render(false); return; }
        if (getFrameIdx() >= count - 1) { stopSimPlay(); render(false); return; }
        setFrameIdx(getFrameIdx() + 1);
        render(true);
        if (getFrameIdx() >= count - 1) stopSimPlay();
        if (state.simPlaying) scheduleSimPlay();
      }, simDelay());
    }
    function toggleSimPlay() {
      const count = frameCount();
      if (!count) return;
      if (state.simPlaying) { stopSimPlay(); render(false); return; }
      if (getFrameIdx() >= count - 1) setFrameIdx(0);
      state.simPlaying = true; state.selectedId = null; render(true); scheduleSimPlay();
    }
    function loadReplayFrames() {
      state.replayLoading = true;
      const src = typeof hooks.replayUrl === 'function' ? hooks.replayUrl() : hooks.replayUrl;
      let p;
      if (hooks.getReplayFrames) {
        p = Promise.resolve(hooks.getReplayFrames());
      } else if (src) {
        p = fetch(src, { credentials: 'same-origin' }).then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
      } else {
        p = Promise.resolve(state.livePayload.replay && state.livePayload.replay.frames || []);
      }
      return p.then(data => {
        const frames = Array.isArray(data) ? data : (data && data.frames || []);
        state.replayFrames = frames;
        state.replayIndex = Math.min(state.replayIndex, Math.max(0, frames.length - 1));
        state.replayLoading = false; state.simError = '';
      }).catch(err => {
        state.replayLoading = false; state.replayFrames = [];
        state.simError = String(err && err.message || err);
      });
    }
    function setMode(mode, simKey) {
      stopSimPlay();
      state.mode = mode;
      if (simKey) state.simKey = simKey;
      state.simIndex = 0; state.replayIndex = 0; state.selectedId = null; state.lastCamKey = '';
      nodeLayer.dataset.structKey = '';
      if (mode === 'sim' && !feedCache[state.simKey]) {
        render(false);
        fetch(SIM_URLS[state.simKey], { credentials: 'same-origin' })
          .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
          .then(data => { feedCache[state.simKey] = data; state.simError = ''; if (state.mode === 'sim') render(true); })
          .catch(err => { state.simError = String(err && err.message || err); if (state.mode === 'sim') render(false); });
      } else if (mode === 'replay') {
        state.replayFrames = [];
        render(false);
        loadReplayFrames().then(() => { if (state.mode === 'replay') render(true); });
      } else {
        render(true);
      }
    }

    rootEl.addEventListener('click', ev => {
      const b = ev.target.closest('button');
      if (!b || !rootEl.contains(b)) return;
      if (b.dataset.larMode === 'live') { setMode('live'); return; }
      if (b.dataset.larMode === 'replay') { setMode('replay'); return; }
      if (b.dataset.larSim) { setMode('sim', b.dataset.larSim); return; }
      const act = b.dataset.larAct;
      if (!act) return;
      if (act === 'play') toggleSimPlay();
      else if (act === 'prev' && frameCount()) { stopSimPlay(); setFrameIdx(Math.max(0, getFrameIdx() - 1)); state.selectedId = null; render(true); }
      else if (act === 'next' && frameCount()) { stopSimPlay(); setFrameIdx(Math.min(frameCount() - 1, getFrameIdx() + 1)); state.selectedId = null; render(true); }
      else if (act === 'reset') { stopSimPlay(); setFrameIdx(0); state.selectedId = null; render(true); }
      else if (act === 'speed') { state.speed = state.speed === 1 ? 2 : state.speed === 2 ? 4 : 1; if (state.simPlaying) scheduleSimPlay(); render(false); }
      else if (act === 'skeleton') { state.showSkeleton = !state.showSkeleton; state.lastCamKey = ''; render(true); }
      else if (act === 'fit') { state.lastCamKey = ''; if (state.model) { state.transform = cameraTargetFor(state.model); applyTransform(); } }
      else if (act === 'zoom-in' || act === 'zoom-out') {
        const w = container.clientWidth, h = container.clientHeight, cx = w / 2, cy = h / 2;
        const old = state.transform.k, k = Math.max(0.3, Math.min(2.6, old * (act === 'zoom-in' ? 1.2 : 1 / 1.2))), r = k / old;
        state.transform = { k, x: cx - (cx - state.transform.x) * r, y: cy - (cy - state.transform.y) * r };
        applyTransform();
      }
      else if (act === 'close-drawer') { state.selectedId = null; render(false); }
    });

    const rangeInput = $('.lar-timeline input');
    rangeInput.addEventListener('input', () => { stopSimPlay(); setFrameIdx(Math.max(0, Math.min(frameCount() - 1, Number(rangeInput.value) || 0))); state.selectedId = null; render(true); });

    let drag = null;
    svg.addEventListener('pointerdown', ev => {
      if (ev.target.closest('.lar-node')) return;
      if (camAnim) { cancelAnimationFrame(camAnim); camAnim = null; }
      drag = { px: ev.clientX, py: ev.clientY, x: state.transform.x, y: state.transform.y, moved: false };
      svg.classList.add('lar-dragging');
      svg.setPointerCapture(ev.pointerId);
    });
    svg.addEventListener('pointermove', ev => {
      if (!drag) return;
      const dx = ev.clientX - drag.px, dy = ev.clientY - drag.py;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      state.transform.x = drag.x + dx; state.transform.y = drag.y + dy;
      applyTransform();
    });
    svg.addEventListener('pointerup', () => {
      if (drag && !drag.moved && state.selectedId) { state.selectedId = null; render(false); }
      drag = null; svg.classList.remove('lar-dragging');
    });
    svg.addEventListener('wheel', ev => {
      if (ev.ctrlKey || ev.metaKey) {
        ev.preventDefault();
        const f = ev.deltaY < 0 ? 1.1 : 0.91, old = state.transform.k, k = Math.max(0.3, Math.min(2.6, old * f)), r = k / old;
        state.transform.k = k; state.transform.x = (container.clientWidth / 2) * (1 - r) + state.transform.x * r;
        applyTransform();
      }
    }, { passive: false });

    function onKey(ev) {
      if (ev.key === 'Escape' && state.selectedId) { state.selectedId = null; render(false); }
    }
    document.addEventListener('keydown', onKey);

    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => { if (state.model && rootEl.offsetParent !== null) { svg.setAttribute('viewBox', `0 0 ${container.clientWidth} ${container.clientHeight}`); } }) : null;
    if (ro) ro.observe(container);

    const timer = setInterval(() => {
      if (state.destroyed || state.mode !== 'live' || rootEl.offsetParent === null) return;
      const payload = hooks.getPayload ? hooks.getPayload() : state.livePayload;
      state.livePayload = payload || {};
      const model = currentModel(), sig = JSON.stringify([model.nodes.map(n => [n.id, n.visible, n.state, n.sub]), model.summary.tag, model.summary.text]);
      if (sig !== state.lastRenderSig) render(true);
    }, 300);

    render(false);
    return {
      update(payload) {
        state.livePayload = payload || state.livePayload;
        if (state.mode === 'live') render(false);
      },
      setMode(mode, simKey) { setMode(mode, simKey); },
      refreshReplay() {
        if (state.mode !== 'replay') return;
        return loadReplayFrames().then(() => { if (state.mode === 'replay') render(true); });
      },
      destroy() {
        state.destroyed = true; stopSimPlay();
        clearInterval(timer);
        if (camAnim) cancelAnimationFrame(camAnim);
        if (ro) ro.disconnect();
        document.removeEventListener('keydown', onKey);
        container.innerHTML = '';
      },
    };
  }

  return { STAGES, buildLiveModel, buildSimModel, mount };
});
