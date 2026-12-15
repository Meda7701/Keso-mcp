/**
 * DOM minimal pour exécuter les scripts du dashboard dans un contexte `vm`.
 * Il ne couvre que ce que nos scripts utilisent, sur notre propre balisage.
 */
import vm from "node:vm";

type Listener = (event: FakeEvent) => unknown;

export class FakeEvent {
  public defaultPrevented = false;
  public currentTarget: unknown = null;
  public target: unknown = null;
  public constructor(public readonly type: string, init: { detail?: unknown; key?: string } = {}) {
    this.detail = init.detail;
    this.key = init.key;
  }
  public readonly detail: unknown;
  public readonly key: string | undefined;
  public preventDefault(): void {
    this.defaultPrevented = true;
  }
}

class EventTargetBase {
  private readonly listeners = new Map<string, Listener[]>();
  public addEventListener(type: string, listener: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  protected fire(event: FakeEvent): void {
    for (const listener of this.listeners.get(event.type) ?? []) {
      event.currentTarget = this;
      void listener(event);
    }
  }
  public dispatchEvent(event: FakeEvent): boolean {
    if (event.target === null) event.target = this;
    this.fire(event);
    return !event.defaultPrevented;
  }
}

export class FakeText {
  public parent: FakeElement | null = null;
  public constructor(public data: string) {}
  public get textContent(): string {
    return this.data;
  }
  public cloneNode(): FakeText {
    return new FakeText(this.data);
  }
}

type FakeChild = FakeElement | FakeText;

/** Collection proche d'une NodeList : indexable et itérable, sans map/filter. */
export class FakeNodeList<T> implements Iterable<T> {
  [index: number]: T;
  public readonly length: number;

  public constructor(private readonly values: T[]) {
    this.length = values.length;
    values.forEach((value, index) => { this[index] = value; });
  }

  public item(index: number): T | null {
    return this.values[index] ?? null;
  }

  public forEach(callback: (value: T, index: number, list: FakeNodeList<T>) => void): void {
    this.values.forEach((value, index) => callback(value, index, this));
  }

  public [Symbol.iterator](): Iterator<T> {
    return this.values[Symbol.iterator]();
  }
}

const VOID_TAGS = new Set(["meta", "link", "input", "br", "img", "hr"]);

function decodeEntities(value: string): string {
  return value
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCharCode(Number(code)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&");
}

function kebab(name: string): string {
  return name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`);
}

interface SimpleSelector {
  tag: string | null;
  id: string | null;
  classes: string[];
  attributes: { name: string; value: string | null }[];
}

function parseSelector(selector: string): SimpleSelector[] {
  return selector.split(",").map((part) => {
    const source = part.trim();
    const parsed: SimpleSelector = { tag: null, id: null, classes: [], attributes: [] };
    const pattern = /^[a-z][a-z0-9-]*|#[\w-]+|\.[\w-]+|\[([\w-]+)(?:="?([^"\]]*)"?)?\]/gi;
    let consumed = 0;
    for (const match of source.matchAll(pattern)) {
      if (match.index !== consumed) throw new Error(`unsupported selector: ${selector}`);
      consumed += match[0].length;
      const token = match[0];
      if (token.startsWith("#")) parsed.id = token.slice(1);
      else if (token.startsWith(".")) parsed.classes.push(token.slice(1));
      else if (token.startsWith("[")) parsed.attributes.push({ name: match[1] ?? "", value: match[2] ?? null });
      else parsed.tag = token.toLowerCase();
    }
    if (consumed !== source.length) throw new Error(`unsupported selector: ${selector}`);
    return parsed;
  });
}

export class FakeElement extends EventTargetBase {
  public parent: FakeElement | null = null;
  public readonly attributes = new Map<string, string>();
  public childNodes: FakeChild[] = [];
  public content: FakeElement | null = null;
  public value = "";
  public checked = false;
  public disabled = false;
  public readOnly = false;
  public required = false;
  public colSpan = 1;
  public title = "";
  public htmlFor = "";
  public type = "";
  public name = "";
  public readonly classList = {
    contains: (name: string): boolean => this.classNames().includes(name),
    add: (name: string): void => this.setClasses([...new Set([...this.classNames(), name])]),
    remove: (name: string): void => this.setClasses(this.classNames().filter((item) => item !== name)),
    toggle: (name: string, force?: boolean): boolean => {
      const next = force ?? !this.classList.contains(name);
      if (next) this.classList.add(name);
      else this.classList.remove(name);
      return next;
    },
  };
  public readonly dataset: Record<string, string | undefined>;

  public constructor(public readonly tagName: string, public readonly ownerDocument: FakeDocument) {
    super();
    this.dataset = new Proxy({}, {
      get: (_target, key) => (typeof key === "string" ? this.getAttribute(`data-${kebab(key)}`) ?? undefined : undefined),
      set: (_target, key, value) => {
        if (typeof key === "string") this.setAttribute(`data-${kebab(key)}`, String(value));
        return true;
      },
    });
  }

  private classNames(): string[] {
    return (this.getAttribute("class") ?? "").split(/\s+/).filter(Boolean);
  }
  private setClasses(names: string[]): void {
    this.setAttribute("class", names.join(" "));
  }

  public get id(): string { return this.getAttribute("id") ?? ""; }
  public set id(value: string) { this.setAttribute("id", value); }
  public get className(): string { return this.getAttribute("class") ?? ""; }
  public set className(value: string) { this.setAttribute("class", value); }
  public get hidden(): boolean { return this.attributes.has("hidden"); }
  public set hidden(value: boolean) {
    if (value) this.setAttribute("hidden", "");
    else this.removeAttribute("hidden");
  }

  public getAttribute(name: string): string | null { return this.attributes.get(name) ?? null; }
  public setAttribute(name: string, value: string): void { this.attributes.set(name, String(value)); }
  public removeAttribute(name: string): void { this.attributes.delete(name); }
  public hasAttribute(name: string): boolean { return this.attributes.has(name); }

  public get children(): FakeElement[] {
    return this.childNodes.filter((node): node is FakeElement => node instanceof FakeElement);
  }
  public get firstElementChild(): FakeElement | null { return this.children[0] ?? null; }
  public get textContent(): string { return this.childNodes.map((node) => node.textContent).join(""); }
  public set textContent(value: string) { this.replaceChildren(String(value)); }

  public appendChild<T extends FakeChild>(node: T): T {
    if (node.parent !== null) node.parent.childNodes = node.parent.childNodes.filter((child) => child !== node);
    node.parent = this;
    this.childNodes.push(node);
    return node;
  }
  public append(...nodes: (FakeChild | string)[]): void {
    for (const node of nodes) this.appendChild(typeof node === "string" ? new FakeText(node) : node);
  }
  public replaceChildren(...nodes: (FakeChild | string)[]): void {
    for (const child of this.childNodes) child.parent = null;
    this.childNodes = [];
    this.append(...nodes);
  }
  public remove(): void {
    if (this.parent !== null) {
      this.parent.childNodes = this.parent.childNodes.filter((child) => child !== this);
      this.parent = null;
    }
  }
  public cloneNode(deep = false): FakeElement {
    const copy = new FakeElement(this.tagName, this.ownerDocument);
    for (const [name, value] of this.attributes) copy.attributes.set(name, value);
    Object.assign(copy, { value: this.value, checked: this.checked, disabled: this.disabled, readOnly: this.readOnly, required: this.required, type: this.type, name: this.name });
    if (deep) for (const child of this.childNodes) copy.appendChild(child.cloneNode(true));
    return copy;
  }
  public focus(): void { this.ownerDocument.activeElement = this; }
  public reset(): void {
    for (const element of this.descendants()) {
      if (element.tagName === "input") { element.value = ""; element.checked = false; }
    }
  }

  public *descendants(): Generator<FakeElement> {
    for (const child of this.children) {
      yield child;
      yield* child.descendants();
    }
  }
  public matches(selector: string): boolean {
    return parseSelector(selector).some((simple) =>
      (simple.tag === null || simple.tag === this.tagName)
      && (simple.id === null || simple.id === this.id)
      && simple.classes.every((name) => this.classList.contains(name))
      && simple.attributes.every((attribute) => this.hasAttribute(attribute.name)
        && (attribute.value === null || this.getAttribute(attribute.name) === attribute.value)));
  }
  public querySelectorAll(selector: string): FakeNodeList<FakeElement> {
    return new FakeNodeList([...this.descendants()].filter((element) => element.matches(selector)));
  }
  public querySelector(selector: string): FakeElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  public override dispatchEvent(event: FakeEvent): boolean {
    if (event.target === null) event.target = this;
    // Propagation jusqu'au document, comme les événements bouillonnants.
    this.fire(event);
    let node = this.parent;
    while (node !== null) {
      node.fire(event);
      node = node.parent;
    }
    return !event.defaultPrevented;
  }
}

export class FakeDocument extends EventTargetBase {
  public readonly root: FakeElement;
  public title = "";
  public activeElement: FakeElement | null = null;

  public constructor(html: string) {
    super();
    this.root = new FakeElement("#root", this);
    this.parse(html);
  }

  private parse(html: string): void {
    const stack: FakeElement[] = [this.root];
    const tokens = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-z0-9]+)\s*>|<([a-z0-9]+)((?:\s+[^\s=/>]+(?:="[^"]*")?)*)\s*(\/?)>|([^<]+)/gi;
    for (const match of html.matchAll(tokens)) {
      const parent = stack.at(-1);
      if (parent === undefined) throw new Error("unbalanced html");
      const [, closing, opening, attributeSource, selfClosing, text] = match;
      if (text !== undefined) {
        parent.appendChild(new FakeText(decodeEntities(text)));
      } else if (closing !== undefined) {
        const closed = stack.pop();
        const tag = closing.toLowerCase();
        if (closed?.tagName !== tag && !(tag === "template" && closed?.tagName === "#fragment")) {
          throw new Error(`mismatched </${tag}>`);
        }
        if (tag === "template") stack.pop();
      } else if (opening !== undefined) {
        const element = new FakeElement(opening.toLowerCase(), this);
        for (const attribute of (attributeSource ?? "").matchAll(/([^\s=/>]+)(?:="([^"]*)")?/g)) {
          element.attributes.set(attribute[1] ?? "", decodeEntities(attribute[2] ?? ""));
        }
        element.required = element.hasAttribute("required");
        element.readOnly = element.hasAttribute("readonly");
        element.type = element.getAttribute("type") ?? "";
        element.name = element.getAttribute("name") ?? "";
        parent.appendChild(element);
        if (element.tagName === "template") {
          element.content = new FakeElement("#fragment", this);
          stack.push(element, element.content);
        } else if (!VOID_TAGS.has(element.tagName) && selfClosing !== "/") {
          stack.push(element);
        }
      }
    }
    if (stack.length !== 1) throw new Error("unclosed html elements");
    for (const element of this.root.descendants()) {
      if (element.tagName === "textarea") element.value = element.textContent;
      if (element.tagName === "select") element.value = element.querySelector("option")?.getAttribute("value") ?? "";
    }
  }

  public get body(): FakeElement {
    const body = this.root.querySelector("body");
    if (body === null) throw new Error("no body");
    return body;
  }
  public getElementById(id: string): FakeElement | null {
    return this.root.querySelector(`#${id}`);
  }
  public querySelectorAll(selector: string): FakeNodeList<FakeElement> {
    return this.root.querySelectorAll(selector);
  }
  public querySelector(selector: string): FakeElement | null {
    return this.root.querySelector(selector);
  }
  public createElement(tag: string): FakeElement {
    return new FakeElement(tag.toLowerCase(), this);
  }
  public createElementNS(_namespace: string, tag: string): FakeElement {
    return new FakeElement(tag, this);
  }
  public createRange():{ selectNodeContents(): void } {
    return { selectNodeContents: () => undefined };
  }
  public byId(id: string): FakeElement {
    const element = this.getElementById(id);
    if (element === null) throw new Error(`missing #${id}`);
    return element;
  }
}

class FakeFormData {
  private readonly entries: [string, string][] = [];
  public constructor(form: FakeElement) {
    for (const element of form.descendants()) {
      const name = element.getAttribute("name");
      if (name === null || !["input", "select", "textarea"].includes(element.tagName)) continue;
      if (element.type === "checkbox" && !element.checked) continue;
      this.entries.push([name, element.value]);
    }
  }
  public get(name: string): string | null { return this.entries.find(([key]) => key === name)?.[1] ?? null; }
  public getAll(name: string): string[] { return this.entries.filter(([key]) => key === name).map(([, value]) => value); }
}

export interface FetchCall { path: string; method: string; body: unknown }
/** `type: "opaqueredirect"` simule une redirection non suivie ; une exception, une panne réseau. */
export type FetchRoute = (call: FetchCall) => { status: number; body: unknown; type?: string };

export interface Browser {
  document: FakeDocument;
  window: EventTargetBase & { confirmAnswer: boolean };
  location: { pathname: string; search: string; hash: string };
  calls: FetchCall[];
  run(script: string): void;
  navigate(hash: string): Promise<void>;
  settle(): Promise<void>;
}

/** Charge `html` à `url`, avec une API simulée par `routes` (chemin → réponse). */
export function createBrowser(html: string, url: string, routes: Record<string, FetchRoute>): Browser {
  const parsed = new URL(url, "https://keso.example.test");
  const location = { pathname: parsed.pathname, search: parsed.search, hash: parsed.hash };
  const document = new FakeDocument(html);
  const calls: FetchCall[] = [];
  const window = Object.assign(new EventTargetBase(), {
    confirmAnswer: true,
    confirm(): boolean { return window.confirmAnswer; },
    getSelection: () => null,
  });
  const fetch = (path: string, init: { method?: string; body?: string } = {}): Promise<unknown> => {
    const call = { path, method: init.method ?? "GET", body: init.body === undefined ? undefined : JSON.parse(init.body) as unknown };
    calls.push(call);
    const route = routes[`${call.method} ${path}`];
    let result: ReturnType<FetchRoute>;
    try { result = route === undefined ? { status: 404, body: { error: "not_found" } } : route(call); }
    catch { return Promise.reject(new TypeError("Failed to fetch")); }
    return Promise.resolve({ ok: result.status >= 200 && result.status < 300, status: result.status, type: result.type ?? "basic", json: () => Promise.resolve(structuredClone(result.body)) });
  };
  const history = {
    replaceState(_state: unknown, _title: string, next: string): void {
      const target = new URL(next, `https://keso.example.test${location.pathname}`);
      location.pathname = target.pathname;
      location.search = target.search;
      location.hash = target.hash;
    },
  };
  const context = vm.createContext({
    document,
    window,
    location,
    history,
    fetch,
    URL,
    FormData: FakeFormData,
    CustomEvent: FakeEvent,
    navigator: { clipboard: { writeText: () => Promise.resolve() } },
    console,
  });
  const settle = async (): Promise<void> => {
    for (let index = 0; index < 10; index += 1) await new Promise((resolve) => setImmediate(resolve));
  };
  return {
    document,
    window,
    location,
    calls,
    run: (script) => { vm.runInContext(script, context); },
    navigate: async (hash) => {
      location.hash = hash;
      window.dispatchEvent(new FakeEvent("hashchange"));
      await settle();
    },
    settle,
  };
}
