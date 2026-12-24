"use strict";
/*
 * Runs the questions app's <script> (src/refdesk/_apps/questions.html) in Node against a minimal DOM and a scripted
 * MCP Apps host, with no npm dependency. tests/test_question_app.py drives it:
 *
 *   node question_app_harness.js <questions.html>  < {"scenario": "...", "data": {...}}
 *
 * and gets one JSON object back on stdout: what the app posted to the host, what it rendered, and every security
 * violation the DOM saw. The script runs in a vm context whose code generation from strings is disabled (no eval,
 * no new Function); markup sinks (innerHTML, outerHTML, insertAdjacentHTML, document.write) throw and are recorded;
 * event-handler and URL attributes are recorded; timers run on a fake clock the scenario advances.
 */
const fs = require("fs");
const vm = require("vm");

const HTML_NS = "http://www.w3.org/1999/xhtml";
const URL_ATTRS = new Set(["href", "src", "xlink:href", "action", "formaction", "srcdoc", "data", "poster", "background"]);

function walk(node, out) {
  out = out || [];
  out.push(node);
  node.childNodes.forEach((child) => walk(child, out));
  return out;
}

function makeStyle() {
  const props = {};
  return {
    _props: props,
    setProperty(name, value) { props[String(name)] = String(value); },
    getPropertyValue(name) { return props[name] || ""; },
    removeProperty(name) { delete props[name]; },
  };
}

class Node {
  constructor(doc) {
    this.ownerDocument = doc;
    this.parentNode = null;
    this.childNodes = [];
  }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  appendChild(child) {
    if (!(child instanceof Node)) { throw new TypeError("appendChild needs a node"); }
    if (child.parentNode) { child.parentNode.removeChild(child); }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const index = this.childNodes.indexOf(child);
    if (index < 0) { throw new Error("removeChild: not a child"); }
    this.childNodes.splice(index, 1);
    child.parentNode = null;
    return child;
  }
  get textContent() { return this.childNodes.map((child) => child.textContent).join(""); }
  set textContent(value) {
    this.childNodes.forEach((child) => { child.parentNode = null; });
    this.childNodes = [];
    const data = value === null || value === undefined ? "" : String(value);
    if (data) { this.appendChild(new Text(this.ownerDocument, data)); }
  }
}

class Text extends Node {
  constructor(doc, data) {
    super(doc);
    this.nodeType = 3;
    this.data = data;
  }
  get textContent() { return this.data; }
  set textContent(value) { this.data = String(value); }
}

class Element extends Node {
  constructor(doc, tag, ns) {
    super(doc);
    this.nodeType = 1;
    this.localName = String(tag).toLowerCase();
    this.tagName = this.localName.toUpperCase();
    this.namespaceURI = ns;
    this.attributes = new Map();
    this.listeners = {};
    this.style = makeStyle();
    this._value = "";
    this.checked = false;
    doc.created.push(this);
  }
  setAttribute(name, value) {
    name = String(name);
    value = String(value);
    const lower = name.toLowerCase();
    if (lower.startsWith("on")) { this.ownerDocument.violation("event-handler attribute " + name); }
    if (URL_ATTRS.has(lower)) { this.ownerDocument.violation("URL attribute " + name + "=" + value); }
    if (lower === "style") { this.ownerDocument.violation("inline style attribute"); }
    this.attributes.set(name, value);
    if (lower === "checked") { this.checked = true; }
    if (lower === "value") { this.value = value; }
  }
  get value() { return this._value; }
  set value(v) { this._value = v === null || v === undefined ? "" : String(v); } /* as a form control coerces */
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  get disabled() { return this.attributes.has("disabled"); }
  get id() { return this.getAttribute("id") || ""; }
  addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn); }
  dispatch(type, extra) {
    const event = Object.assign({
      type, target: this, currentTarget: this, defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; }, stopPropagation() {},
    }, extra || {});
    (this.listeners[type] || []).slice().forEach((fn) => fn.call(this, event));
    return event;
  }
  click() {
    if (this.disabled) { return false; }
    if (this.localName === "input" && this.getAttribute("type") === "radio") {
      walk(this.ownerDocument.documentElement)
        .filter((n) => n instanceof Element && n.localName === "input" && n.getAttribute("name") === this.getAttribute("name"))
        .forEach((n) => { n.checked = false; });
      this.checked = true;
      this.dispatch("click");
      this.dispatch("change");
      return true;
    }
    this.dispatch("click");
    return true;
  }
  focus() { this.ownerDocument.activeElement = this; }
  getBoundingClientRect() {
    const count = walk(this).length;
    return { width: 640, height: 40 + 10 * count, top: 0, left: 0, right: 640, bottom: 40 + 10 * count };
  }
  get innerHTML() { this.ownerDocument.violation("innerHTML read"); return ""; }
  set innerHTML(value) { this.ownerDocument.violation("innerHTML"); throw new Error("innerHTML is forbidden"); }
  get outerHTML() { this.ownerDocument.violation("outerHTML read"); return ""; }
  set outerHTML(value) { this.ownerDocument.violation("outerHTML"); throw new Error("outerHTML is forbidden"); }
  insertAdjacentHTML() { this.ownerDocument.violation("insertAdjacentHTML"); throw new Error("insertAdjacentHTML is forbidden"); }
}

class Document {
  constructor() {
    this.created = [];
    this.violations = [];
    this.documentElement = new Element(this, "html", HTML_NS);
    this.body = new Element(this, "body", HTML_NS);
    this.documentElement.appendChild(this.body);
    const main = new Element(this, "main", HTML_NS);
    main.setAttribute("id", "app");
    this.body.appendChild(main);
    this.activeElement = this.body;
    this.created = [];
  }
  violation(what) { this.violations.push(what); }
  createElement(tag) { return new Element(this, tag, HTML_NS); }
  createElementNS(ns, tag) { return new Element(this, tag, ns); }
  createTextNode(data) { return new Text(this, String(data)); }
  getElementById(id) {
    return walk(this.documentElement).find((n) => n instanceof Element && n.getAttribute("id") === id) || null;
  }
  write() { this.violation("document.write"); throw new Error("document.write is forbidden"); }
  writeln() { this.violation("document.writeln"); throw new Error("document.writeln is forbidden"); }
}

async function flush() {
  for (let i = 0; i < 12; i += 1) { await new Promise((resolve) => setImmediate(resolve)); }
}

function makeEnv(options) {
  options = options || {};
  const document = new Document();
  const alerts = [];
  const posted = [];
  const clock = { now: 0, seq: 0, tasks: [] };
  const observers = [];
  const parent = {
    postMessage(message, origin) { posted.push({ message: JSON.parse(JSON.stringify(message)), origin }); },
  };
  const listeners = {};
  const context = {
    document,
    console: { log() {}, warn() {}, error() {}, info() {} },
    setTimeout(fn, ms) {
      clock.seq += 1;
      clock.tasks.push({ id: clock.seq, at: clock.now + (Number(ms) || 0), fn });
      return clock.seq;
    },
    clearTimeout(id) { clock.tasks = clock.tasks.filter((task) => task.id !== id); },
    addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    removeEventListener(type, fn) { listeners[type] = (listeners[type] || []).filter((f) => f !== fn); },
    alert(message) { alerts.push(String(message)); },
    Intl,
  };
  context.window = context;
  context.self = context;
  context.parent = options.standalone ? context : parent;
  if (options.resizeObserver !== false) {
    context.ResizeObserver = class {
      constructor(callback) { this.callback = callback; this.targets = []; observers.push(this); }
      observe(target) { this.targets.push(target); }
      disconnect() { this.targets = []; this.disconnected = true; }
    };
  }
  vm.createContext(context, { codeGeneration: { strings: false, wasm: false } });

  const env = {
    document, context, posted, alerts, listeners, observers, clock,
    run(script) { vm.runInContext(script, context, { filename: "questions.html#script" }); },
    deliver(data, source) {
      const event = { data, source: source === undefined ? parent : source, origin: "null" };
      (listeners.message || []).slice().forEach((fn) => fn(event));
    },
    messages() { return posted.map((entry) => entry.message); },
    requests(method) { return env.messages().filter((m) => m.method === method && m.id !== undefined); },
    lastRequest(method) { const all = env.requests(method); return all[all.length - 1]; },
    notifications(method) { return env.messages().filter((m) => m.method === method && m.id === undefined); },
    toolCalls(name) { return env.requests("tools/call").filter((m) => !name || m.params.name === name); },
    respond(req, result) { env.deliver({ jsonrpc: "2.0", id: req.id, result }); },
    respondError(req, error) { env.deliver({ jsonrpc: "2.0", id: req.id, error }); },
    async advance(ms) {
      const end = clock.now + ms;
      for (;;) {
        await flush();
        clock.tasks.sort((a, b) => a.at - b.at || a.id - b.id);
        const next = clock.tasks[0];
        if (!next || next.at > end) { break; }
        clock.tasks.shift();
        clock.now = next.at;
        next.fn();
      }
      clock.now = end;
      await flush();
    },
    root() { return document.getElementById("app"); },
    elements() { return walk(document.documentElement).filter((n) => n instanceof Element); },
    byAction(action) { return env.elements().filter((e) => e.getAttribute("data-action") === action); },
    byTag(tag) { return env.elements().filter((e) => e.localName === tag); },
    byId(id) { return document.getElementById(id); },
    async click(el) { el.click(); await flush(); },
    async type(el, value) { el.value = value; el.dispatch("input"); await flush(); },
  };
  return env;
}

function snapshot(env) {
  const elements = env.elements();
  const tags = {};
  elements.forEach((e) => { tags[e.localName] = (tags[e.localName] || 0) + 1; });
  const createdTags = {};
  env.document.created.forEach((e) => { createdTags[e.localName] = (createdTags[e.localName] || 0) + 1; });
  const texts = walk(env.document.documentElement).filter((n) => n instanceof Text).map((n) => n.data);
  const attributes = [];
  elements.forEach((e) => e.attributes.forEach((value, name) => attributes.push([e.localName, name, value])));
  const svgTitle = (el) => el.childNodes.filter((n) => n instanceof Element && n.localName === "title")
    .map((n) => n.textContent).join("");
  const live = env.byId("live-status");
  const style = env.document.documentElement.style;
  const isText = (e) => e.localName === "textarea" || (e.localName === "input" && e.getAttribute("type") === "text");
  return {
    text: env.root().textContent,
    texts,
    live: live ? live.textContent : null,
    busy: env.root().getAttribute("aria-busy"),
    disabledActions: elements.filter((e) => e.getAttribute("data-action") && e.disabled).map((e) => e.getAttribute("data-action")),
    fields: Object.fromEntries(elements.filter(isText).map((e) => [e.getAttribute("id"), e.value])),
    checked: elements.filter((e) => e.localName === "input" && e.getAttribute("type") === "radio" && e.checked)
      .map((e) => e.getAttribute("value")),
    chart: {
      polylines: elements.filter((e) => e.localName === "polyline").map((e) => ({ cls: e.getAttribute("class"), points: e.getAttribute("points") })),
      circles: elements.filter((e) => e.localName === "circle").map((e) => ({ cls: e.getAttribute("class"), title: svgTitle(e) })),
      axis: elements.filter((e) => e.localName === "text").map((e) => e.textContent),
      legend: elements.filter((e) => e.localName === "li" && e.parentNode && /legend/.test(e.parentNode.getAttribute("class") || ""))
        .map((e) => e.textContent),
    },
    sizing: { height: style.height || "", width: style.width || "", maxHeight: style.maxHeight || "", maxWidth: style.maxWidth || "" },
    tags,
    createdTags,
    attributes,
    actions: elements.map((e) => e.getAttribute("data-action")).filter(Boolean),
    violations: env.document.violations.slice(),
    alerts: env.alerts.slice(),
    pwned: env.context.pwned === undefined ? null : String(env.context.pwned),
    theme: env.document.documentElement.getAttribute("data-theme"),
    styleProps: Object.assign({}, env.document.documentElement.style._props),
    activeKey: env.document.activeElement && env.document.activeElement.rdFocusKey || null,
    messages: env.messages(),
  };
}

const INIT_RESULT = (hostContext) => ({
  protocolVersion: "2026-01-26",
  hostInfo: { name: "harness-host", version: "0" },
  hostCapabilities: { serverTools: {} },
  hostContext: hostContext || { theme: "light" },
});

async function boot(script, options) {
  options = options || {};
  const env = makeEnv(options);
  env.run(script);
  await flush();
  if (options.initialize !== false && !options.standalone) {
    env.respond(env.lastRequest("ui/initialize"), INIT_RESULT(options.hostContext));
    await flush();
  }
  return env;
}

function toolResult(payload, options) {
  options = options || {};
  const text = JSON.stringify(payload);
  const result = { content: [{ type: "text", text }] };
  if (!options.textOnly) { result.structuredContent = payload; }
  return result;
}

async function showQuestion(env, question, options) {
  env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-input", params: { arguments: { question_id: question.id } } });
  await flush();
  env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(question, options) });
  await flush();
}

/* ---------- scenarios ---------- */

const scenarios = {
  async handshake(script, data) {
    const env = makeEnv({});
    env.run(script);
    await flush();
    const beforeInit = env.messages();
    const init = env.lastRequest("ui/initialize");
    env.respond(init, INIT_RESULT(data.hostContext));
    await flush();
    const afterInit = env.messages();
    const observed = env.observers.map((o) => o.targets.map((t) => t.localName));
    env.document.body.appendChild(env.document.createElement("div"));
    env.observers.forEach((o) => o.callback([]));
    await flush();
    const sizes = env.notifications("ui/notifications/size-changed").map((m) => m.params);
    await env.advance(1499);
    const callsBeforeDelay = env.toolCalls().length;
    await env.advance(1);
    const autoload = env.toolCalls();
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/host-context-changed", params: { theme: "dark" } });
    await flush();
    return { beforeInit, afterInit, observed, sizes, callsBeforeDelay, autoload, snapshot: snapshot(env) };
  },

  async list(script, data) {
    const env = await boot(script);
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-input", params: { arguments: { status: "open" } } });
    await env.advance(5000);
    const callsWhileWaiting = env.toolCalls().length;
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(data.page1, { textOnly: true }) });
    await flush();
    const first = snapshot(env);
    await env.click(env.byAction("more")[0]);
    const more = env.lastRequest("tools/call");
    env.respond(more, toolResult(data.page2));
    await flush();
    const second = snapshot(env);
    const tab = env.byAction("status").find((e) => e.getAttribute("data-status") === "resolved");
    await env.click(tab);
    const tabCall = env.lastRequest("tools/call");
    env.respond(tabCall, toolResult({ questions: [] }));
    await flush();
    const empty = snapshot(env);
    const openTab = env.byAction("status").find((e) => e.getAttribute("data-status") === "open");
    openTab.focus();
    openTab.dispatch("keydown", { key: "ArrowLeft" });
    await flush();
    const keyCall = env.lastRequest("tools/call");
    const keyFocus = env.document.activeElement && env.document.activeElement.getAttribute("data-status");
    env.respond(keyCall, toolResult(data.page1));
    await flush();
    await env.click(env.byAction("open")[0]);
    const openCall = env.lastRequest("tools/call");
    return {
      callsWhileWaiting, first, second, empty, more: more.params, tabCall: tabCall.params, keyCall: keyCall.params,
      keyFocus, openCall: openCall.params,
    };
  },

  async detail(script, data) {
    const env = await boot(script, { hostContext: { theme: "dark" } });
    await showQuestion(env, data.question);
    const shown = snapshot(env);
    const svgNs = env.elements().filter((e) => e.namespaceURI === "http://www.w3.org/2000/svg").map((e) => e.localName);
    const polylines = env.byTag("polyline").map((e) => ({ cls: e.getAttribute("class"), points: e.getAttribute("points") }));
    const markerLines = env.byTag("line").filter((e) => (e.getAttribute("class") || "").includes("marker-line")).length;
    let edit = null;
    if (env.byAction("edit-own").length) {
      await env.click(env.byAction("edit-own")[0]);
      const textarea = env.byId("explanation");
      const checked = env.byTag("input").filter((e) => e.getAttribute("type") === "radio" && e.hasAttribute("checked"))
        .map((e) => e.getAttribute("value"));
      edit = { explanation: textarea && textarea.value, checked, focused: env.document.activeElement === textarea };
    }
    return { shown, svgNs, polylines, markerLines, edit };
  },

  async readonly(script, data) {
    const env = await boot(script);
    await showQuestion(env, data.question);
    const shown = snapshot(env);
    const tags = shown.tags;
    for (const el of env.elements().filter((e) => e.localName === "button" && e.getAttribute("data-action") !== "back")) {
      await env.click(el);
    }
    return {
      shown, inputs: tags.input || 0, textareas: tags.textarea || 0,
      answerCalls: env.toolCalls("answer_question").length, actionsAfter: snapshot(env).actions,
    };
  },

  async confirm(script, data) {
    const env = await boot(script);
    await showQuestion(env, data.question);
    const blank = snapshot(env);
    await env.click(env.byAction("review")[0]);
    const invalid = snapshot(env);
    const radios = env.byTag("input").filter((e) => e.getAttribute("type") === "radio");
    const choice = radios.find((r) => r.getAttribute("value") === data.choiceId);
    await env.click(choice);
    await env.type(env.byId("explanation"), data.explanation);
    const counter = env.byId("explanation-count").textContent;
    const nameInput = env.byId("respondent-name");
    const nameField = nameInput ? { required: nameInput.hasAttribute("required"), maxlength: nameInput.getAttribute("maxlength") } : null;
    if (nameInput && typeof data.name === "string") { await env.type(nameInput, data.name); }
    await env.click(env.byAction("review")[0]);
    const review = snapshot(env);
    const callsAfterReview = env.toolCalls("answer_question").length;
    await env.click(env.byAction("back-to-edit")[0]);
    const backToEdit = {
      explanation: env.byId("explanation").value,
      name: env.byId("respondent-name") ? env.byId("respondent-name").value : null,
      checked: env.byTag("input").filter((e) => e.getAttribute("type") === "radio" && e.hasAttribute("checked")).map((e) => e.getAttribute("value")),
      callsAfterBack: env.toolCalls("answer_question").length,
    };
    await env.click(env.byAction("review")[0]);
    await env.click(env.byAction("confirm")[0]);
    const submitting = snapshot(env);
    const confirmDisabled = env.byAction("confirm").map((e) => e.disabled);
    await env.click(env.byAction("confirm")[0]);
    const calls = env.toolCalls("answer_question");
    let receipt = null;
    if (calls.length) {
      env.respond(calls[0], toolResult(data.receipt));
      await flush();
      receipt = snapshot(env);
    }
    return {
      blank, invalid, counter, nameField, review, callsAfterReview, backToEdit, submitting, confirmDisabled,
      calls: calls.map((c) => c), receipt,
    };
  },

  async guard(script, data) {
    const env = await boot(script);
    const stranger = { postMessage() {} };
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(data.question) }, stranger);
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(data.question) }, null);
    env.deliver({ jsonrpc: "1.0", method: "ui/notifications/tool-result", params: toolResult(data.question) });
    env.deliver("{\"jsonrpc\":\"2.0\",\"method\":\"ui/notifications/tool-result\"}");
    env.deliver([{ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: toolResult(data.question) }]);
    env.deliver({ jsonrpc: "2.0", method: "ui/resource-teardown", id: 7 }, stranger);
    await flush();
    const ignored = snapshot(env);
    await env.advance(1500);
    const call = env.lastRequest("tools/call");
    env.deliver({ jsonrpc: "2.0", id: call.id, result: toolResult(data.forged) }, stranger);
    await flush();
    const afterForged = snapshot(env);
    env.respond(call, toolResult(data.list));
    await flush();
    return { ignored, afterForged, real: snapshot(env), teardownReplies: env.messages().filter((m) => m.id === 7).length };
  },

  async teardown(script) {
    const env = await boot(script);
    env.deliver({ jsonrpc: "2.0", id: "td-1", method: "ui/resource-teardown", params: { reason: "closed" } });
    await flush();
    const count = env.messages().length;
    env.deliver({ jsonrpc: "2.0", id: 5, method: "ping", params: {} });
    await env.advance(120000);
    return {
      replies: env.messages().filter((m) => m.id === "td-1"),
      postedAfter: env.messages().length - count,
      listenersLeft: (env.listeners.message || []).length,
      disconnected: env.observers.every((o) => o.disconnected === true),
      timersLeft: env.clock.tasks.length,
    };
  },

  async requests(script) {
    const env = await boot(script);
    env.deliver({ jsonrpc: "2.0", id: 41, method: "ping", params: {} });
    env.deliver({ jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "answer_question" } });
    await flush();
    return { replies: env.messages().filter((m) => m.id === 41 || m.id === 42) };
  },

  async standalone(script) {
    const env = makeEnv({ standalone: true });
    env.run(script);
    await env.advance(5000);
    return { snapshot: snapshot(env), listeners: (env.listeners.message || []).length };
  },

  async startup_failure(script) {
    const env = makeEnv({});
    env.run(script);
    await flush();
    env.respondError(env.lastRequest("ui/initialize"), { code: -32601, message: "Method not found" });
    await flush();
    const refused = snapshot(env);
    const env2 = makeEnv({});
    env2.run(script);
    await env2.advance(10000);
    return { refused, timedOut: snapshot(env2), initializedSent: env2.notifications("ui/notifications/initialized").length };
  },

  async cancelled(script, data) {
    const env = await boot(script, { hostContext: { theme: "light", toolInfo: { id: 3, tool: { name: "get_question" } } } });
    await env.advance(30000);
    const waiting = env.toolCalls().length;
    env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-cancelled", params: { reason: "user" } });
    await flush();
    const afterCancel = env.toolCalls().map((c) => c.params);
    env.respond(env.lastRequest("tools/call"), toolResult(data.list));
    await flush();
    return { waiting, afterCancel, snapshot: snapshot(env) };
  },

  /* A scripted session. data.boot: {initResult, hostContext, initialize, standalone}; data.steps run in order:
     host to app: input {arguments} | result {payload or raw, textOnly} | notify {message};
     host replies to the app's tools/call number `call` (negative counts from the end; default the last):
       respond {call, payload or raw, textOnly} | respondError {call, error};
     user: click {action, where: {attr: value}, index} | type {id, value} | choose {value};
     clock and capture: advance {ms} | snap {name}. */
  async steps(script, data) {
    const options = data.boot || {};
    const env = makeEnv({ standalone: options.standalone });
    env.run(script);
    await flush();
    if (options.initialize !== false && !options.standalone) {
      env.respond(env.lastRequest("ui/initialize"), options.initResult || INIT_RESULT(options.hostContext));
      await flush();
    }
    const snaps = {};
    const pick = (step) => {
      const calls = env.toolCalls();
      const index = step.call === undefined ? -1 : step.call;
      const call = calls[index < 0 ? calls.length + index : index];
      if (!call) { throw new Error("no tools/call for " + JSON.stringify(step)); }
      return call;
    };
    for (const step of data.steps) {
      if (step.op === "input") {
        env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-input", params: { arguments: step.arguments || {} } });
      } else if (step.op === "result") {
        env.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: step.raw || toolResult(step.payload, step) });
      } else if (step.op === "notify") {
        env.deliver(step.message);
      } else if (step.op === "respond") {
        env.respond(pick(step), step.raw || toolResult(step.payload, step));
      } else if (step.op === "respondError") {
        env.respondError(pick(step), step.error);
      } else if (step.op === "click") {
        const where = step.where || {};
        const found = env.byAction(step.action).filter((e) => Object.keys(where).every((k) => e.getAttribute(k) === where[k]));
        const el = found[step.index || 0];
        if (!el) { throw new Error("nothing to click for " + JSON.stringify(step) + "; actions: " + snapshot(env).actions.join(",")); }
        await env.click(el);
      } else if (step.op === "type") {
        const el = env.byId(step.id);
        if (!el) { throw new Error("no field " + step.id); }
        await env.type(el, step.value);
      } else if (step.op === "choose") {
        const el = env.byTag("input").find((e) => e.getAttribute("type") === "radio" && e.getAttribute("value") === step.value);
        if (!el) { throw new Error("no choice " + step.value); }
        await env.click(el);
      } else if (step.op === "advance") {
        await env.advance(step.ms);
      } else if (step.op === "snap") {
        snaps[step.name] = snapshot(env);
      } else {
        throw new Error("unknown step " + step.op);
      }
      await flush();
    }
    return { snaps, calls: env.toolCalls().map((c) => c.params), messages: env.messages() };
  },

  async wirebytes(script, data) {
    const match = /function explanationWireBytes\(value\) \{[\s\S]*?\n {2}\}/.exec(script);
    const sandbox = vm.createContext({}, { codeGeneration: { strings: false, wasm: false } });
    vm.runInContext(match[0], sandbox);
    return { counts: data.samples.map((sample) => sandbox.explanationWireBytes(sample)) };
  },
};

async function main() {
  const html = fs.readFileSync(process.argv[2], "utf8");
  const scripts = [];
  const pattern = /<script>([\s\S]*?)<\/script>/g;
  let found;
  while ((found = pattern.exec(html)) !== null) { scripts.push(found[1]); }
  if (scripts.length !== 1) { throw new Error("expected exactly one inline <script>, found " + scripts.length); }
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  const scenario = scenarios[input.scenario];
  if (!scenario) { throw new Error("unknown scenario " + input.scenario); }
  const result = await scenario(scripts[0], input.data || {});
  process.stdout.write(JSON.stringify(result));
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack || error) + "\n");
  process.exit(1);
});
