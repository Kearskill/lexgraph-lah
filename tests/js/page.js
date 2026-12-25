// Runs a script of ours outside a browser, with just enough of a page around it.
'use strict';

const fs = require('node:fs');
const vm = require('node:vm');

function element(id) {
  const classes = new Set();
  const found = new Map();
  return {
    id, value: '', checked: false, disabled: false, textContent: '', innerHTML: '', className: '',
    dataset: {}, style: {}, children: [], options: [], files: [],
    classList: {
      add: (...names) => names.forEach(n => classes.add(n)),
      remove: (...names) => names.forEach(n => classes.delete(n)),
      toggle: (name, on) => ((on ?? !classes.has(name)) ? classes.add(name) : classes.delete(name)),
      contains: name => classes.has(name)
    },
    setAttribute() {}, removeAttribute() {}, getAttribute: () => null,
    addEventListener() {}, removeEventListener() {}, focus() {}, remove() {}, click() {},
    appendChild(child) { this.children.push(child); return child; },
    querySelector(selector) {
      if (!found.has(selector)) found.set(selector, element(selector));
      return found.get(selector);
    },
    querySelectorAll: () => []
  };
}

/**
 * Loads a script, or several. `answer(url, options)` gives what the server says to each
 * request, as `{ status, body }`; `globals` go on the page before the scripts. Returns the
 * page: `run(code)`, `el(id)`, the `requests` made, the files `saved`, `fire(type)`, which
 * tells the page about an event, and `settled()`, which waits until it has nothing to do.
 */
function openPage(files, answer = () => ({}), globals = {}) {
  const elements = new Map();
  const el = id => {
    if (!elements.has(id)) elements.set(id, element(id));
    return elements.get(id);
  };
  const requests = [];
  const saved = [];
  const listeners = [];
  const stored = new Map();
  const storage = {
    getItem: key => stored.get(key) ?? null,
    setItem: (key, value) => stored.set(key, String(value)),
    removeItem: key => stored.delete(key)
  };
  const page = {
    console, setTimeout, clearTimeout, URLSearchParams, TextDecoder, TextEncoder, FormData, btoa, atob,
    location: { search: '', hash: '', href: 'http://localhost/', origin: 'http://localhost' },
    innerWidth: 1000,
    localStorage: storage,
    sessionStorage: storage,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(type, listener) { listeners.push({ type, listener }); },
    removeEventListener() {}, scrollTo() {},
    URL: { createObjectURL: blob => { saved.push(blob); return 'blob:x'; }, revokeObjectURL() {} },
    document: {
      documentElement: element('html'), body: element('body'),
      getElementById: el,
      createElement: element,
      querySelector: selector => el(selector),
      querySelectorAll: () => [],
      addEventListener() {}
    },
    fetch: async (url, options = {}) => {
      requests.push({ url, options });
      const { status = 200, body = {} } = answer(url, options) || {};
      return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
    }
  };
  Object.assign(page, globals);
  page.window = page;
  page.parent = page;
  page.globalThis = page;
  vm.createContext(page);
  for (const file of [].concat(files)) {
    vm.runInContext(fs.readFileSync(file, 'utf8'), page, { filename: file });
  }
  const fire = type => Promise.all(listeners.filter(l => l.type === type).map(l => l.listener({ type })));
  const settled = async () => {
    for (let quiet = 0, seen = -1; quiet < 5; quiet = requests.length === seen ? quiet + 1 : 0) {
      seen = requests.length;
      await new Promise(resolve => setTimeout(resolve, 2));
    }
  };
  return { run: code => vm.runInContext(code, page), el, requests, saved, settled, fire, page };
}

module.exports = { openPage, element };
