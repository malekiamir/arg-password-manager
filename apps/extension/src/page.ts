// The one script that Arg puts into a web page, and only after the user's press. It runs in the
// browser's isolated world: the page shares the document with it, but none of its variables,
// functions or prototypes.
//
// What the page does share is names: `<input name="parentElement">` hides that property on its
// form. So nothing here is read from a form or from an unknown element by its plain name, and
// neither from `document`, although Chrome keeps such names on `document` out of this world.
//
// It finds one login form (docs/m3/DESIGN.md sections 4.3 and 4.5) and writes into it. What each
// field is for, src/words.ts says. It reads what that form holds only for `typed`, sends nothing,
// and changes nothing before `fill`.

import {
  hints,
  isCode,
  isLoginName,
  isNumber,
  isSearch,
  isSignUp,
  isUserName,
  type Role,
  roleOf,
} from './words';

export type State =
  | 'login'
  | 'none'
  /** More than one login form, and none that the user has chosen. */
  | 'several'
  | 'covered'
  /** A form that asks for a new password, and not for the current one. */
  | 'new'
  /** Several password fields, and no telling which one is for the current password. */
  | 'unsure';

export interface Survey {
  /** The document's origin, as the browser has it. */
  origin: string;
  /**
   * The document is the tab's page; it is in a frame, and everything around it has its origin; it
   * is in a frame that stands directly in a page of another site; or it is deeper than that.
   */
  place: 'page' | 'same' | 'other' | 'deeper';
  state: State;
  /** What a `login` form asks for. */
  username: boolean;
  password: boolean;
  code: boolean;
  /** Whether it has a field for a new password: to sign up, or to change the old one. */
  fresh: boolean;
  /** How long that may be, or 0. */
  maxLength: number;
  /** How sure it is that this is the login form: of several documents, the best one counts. */
  rank: number;
  /** Whether the user is in this form. */
  chosen: boolean;
  /** Of the tab's page: other sites that it shows in frames large enough for a login form. */
  others: string[];
}

export interface Values {
  username?: string;
  password?: string;
  code?: string;
  /** The new password, for its field and the one that repeats it. */
  fresh?: string;
}

/** What the form holds. */
export interface Typed {
  username: string;
  password: string;
  /** The new password. Empty also if its two fields differ. */
  fresh: string;
}

/** Which of the values were written. */
export interface Written {
  username: boolean;
  password: boolean;
  code: boolean;
  fresh: boolean;
}

export interface ArgPage {
  place(): Survey['place'];
  survey(): Survey;
  /** `by`: only if this is what sends the form, a button for example. */
  typed(by?: Element): Typed | null;
  fill(values: Values): Written;
}

/** The fields of one form. A one-time code may have a field for each digit. */
interface Form {
  kind: 'login' | 'new';
  element: HTMLFormElement | null;
  username?: HTMLInputElement | undefined;
  password?: HTMLInputElement | undefined;
  code?: HTMLInputElement[] | undefined;
  /** For a new password, and the one that repeats it. Empty if it is not certain which they are. */
  fresh: readonly HTMLInputElement[];
  rank: number;
  chosen: boolean;
  covered?: boolean;
}

type Sight = 'seen' | 'covered' | 'hidden';
type Root = Document | ShadowRoot;
type Point = readonly [x: number, y: number];

function getter<T, V>(prototype: T, name: keyof T & string): (of: T) => V {
  const get = Object.getOwnPropertyDescriptor(prototype, name)?.get;
  if (!get) throw new Error(name);
  return (of) => get.call(of) as V;
}

const parentOf = getter<Node, Element | null>(Node.prototype, 'parentElement');
const nameOf = getter<Element, string>(Element.prototype, 'localName');
const openShadow = getter<Element, ShadowRoot | null>(Element.prototype, 'shadowRoot');
const slotOf = getter<Element, Element | null>(Element.prototype, 'assignedSlot');
const focused = getter<Document, Element | null>(Document.prototype, 'activeElement');
const rootOf = getter<Document, Element>(Document.prototype, 'documentElement');
const scrollTopOf = getter<Element, number>(Element.prototype, 'scrollTop');
const scrollLeftOf = getter<Element, number>(Element.prototype, 'scrollLeft');
const scrollHeightOf = getter<Element, number>(Element.prototype, 'scrollHeight');
const scrollWidthOf = getter<Element, number>(Element.prototype, 'scrollWidth');
const boxOf = (e: Element): DOMRect => Element.prototype.getBoundingClientRect.call(e);

// ---- The document with its shadow trees, and the frames around it ----

/** The elements besides custom ones that can have a shadow tree. */
const HOSTS = new Set(
  'article aside blockquote body div footer h1 h2 h3 h4 h5 h6 header main nav p section span'.split(
    ' ',
  ),
);

/** The shadow tree of an element, open or closed. */
function shadowOf(e: Element): ShadowRoot | null {
  const name = nameOf(e);
  if (!HOSTS.has(name) && !name.includes('-')) return null;
  try {
    if (chrome.dom) return chrome.dom.openOrClosedShadowRoot(e);
    // Firefox has a property instead, which only scripts of extensions see.
    const own = (e as { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
    if (own !== undefined) return own;
  } catch {
    // The browser knows neither.
  }
  return openShadow(e);
}

/** Every element in the order of the document, with those of a shadow tree after its host. */
function elements(root: Root = document, found: Element[] = []): Element[] {
  const inside = 'host' in root ? DocumentFragment.prototype : Document.prototype;
  for (const e of inside.querySelectorAll.call(root, '*')) {
    found.push(e);
    const shadow = shadowOf(e);
    if (shadow) elements(shadow, found);
  }
  return found;
}

const all = (name: string): Element[] => elements().filter((e) => nameOf(e) === name);

/** The element around this one, as it is drawn: out of a shadow tree, and through its slots. */
function around(e: Element): Element | null {
  const parent = parentOf(e);
  if (!parent) {
    const root = Node.prototype.getRootNode.call(e);
    return 'host' in root ? (root as ShadowRoot).host : null;
  }
  return slotOf(e) ?? closedSlot(e, parent) ?? parent;
}

/** The browser does not name the slot in a closed shadow tree. */
function closedSlot(e: Element, parent: Element): Element | undefined {
  const shadow = shadowOf(parent);
  if (shadow?.mode !== 'closed') return undefined;
  const slots = [...shadow.querySelectorAll('slot')];
  return slots.find((slot) => slot.assignedElements().includes(e));
}

function drill(first: Element | null, next: (inside: ShadowRoot) => Element | null): Element | null {
  let e = first;
  // A shadow tree answers with its host, or with nothing, if it has no element of its own there.
  for (let deeper = e; deeper; ) {
    e = deeper;
    const shadow = shadowOf(e);
    deeper = shadow && next(shadow);
    if (deeper === e) break;
  }
  return e;
}

function elementAt(d: Document, [x, y]: Point): Element | null {
  const hit = Document.prototype.elementFromPoint.call(d, x, y) as Element | null;
  return drill(hit, (s) => s.elementFromPoint(x, y));
}

function activeIn(d: Document): Element | null {
  return drill(focused(d), (s) => s.activeElement);
}

/** The frame that shows this window, if the document around it has the same origin. */
function frameOf(w: Window): HTMLIFrameElement | null {
  try {
    return w.parent.origin === self.origin ? (w.frameElement as HTMLIFrameElement | null) : null;
  } catch {
    return null;
  }
}

function place(): Survey['place'] {
  let w: Window = window;
  while (frameOf(w)) w = w.parent;
  if (w === w.top) return w === window ? 'page' : 'same';
  return w.parent === w.top ? 'other' : 'deeper';
}

// ---- What the user can see ----

/** Less than a fifth of full strength counts as hidden. */
const FAINT = 0.2;
/** Smaller than any field that a person types into, in CSS pixels. */
const NARROW = 30;
const FLAT = 10;

/** Whether an element is drawn, large enough, and somewhere on its page. */
function drawn(e: HTMLElement, w: Window, width: number, height: number): boolean {
  const shown = e.checkVisibility({ visibilityProperty: true, contentVisibilityAuto: true });
  // Pages keep fields for password managers that they hide from everyone else.
  if (!shown || e.getAttribute('aria-hidden') === 'true') return false;
  if (strength(e, w) < FAINT && !standsIn(e)) return false;
  const box = boxOf(e);
  return box.width >= width && box.height >= height && onPage(e, box, w);
}

/** How strongly an element is drawn, with everything around it. */
function strength(e: Element | null, w: Window): number {
  if (!e) return 1;
  const { opacity, filter } = w.getComputedStyle(e);
  let all = Number(opacity);
  for (const [, part, percent] of filter.matchAll(/opacity\(([\d.e+-]+)(%?)\)/g)) {
    all *= Number(part) / (percent ? 100 : 1);
  }
  return all * strength(around(e), w);
}

/**
 * Whether a label is drawn in the place of a transparent field, until someone types into it. Not
 * for passwords.
 */
function standsIn(e: HTMLElement): boolean {
  if (!(e instanceof HTMLInputElement) || e.type === 'password') return false;
  const field = boxOf(e);
  return Array.from(e.labels ?? []).some((label) => {
    const box = boxOf(label);
    const apart =
      box.right <= field.left ||
      box.left >= field.right ||
      box.bottom <= field.top ||
      box.top >= field.bottom;
    return !apart && drawn(label, window, NARROW, FLAT);
  });
}

/** Whether a box can be reached by scrolling the page, or a part of it that scrolls by itself. */
function onPage(e: Element, box: DOMRect, w: Window): boolean {
  const within = (left: number, top: number, width: number, height: number): boolean =>
    left + box.width > 0 && top + box.height > 0 && left < width && top < height;
  const root = rootOf(w.document);
  const wide = Math.max(scrollWidthOf(root), w.innerWidth);
  const high = Math.max(scrollHeightOf(root), w.innerHeight);
  if (within(box.left + w.scrollX, box.top + w.scrollY, wide, high)) return true;
  for (let a = around(e); a; a = around(a)) {
    const { overflowX, overflowY } = w.getComputedStyle(a);
    if (!/auto|scroll/.test(overflowX + overflowY)) continue;
    const part = boxOf(a);
    const left = box.left - part.left + scrollLeftOf(a);
    const top = box.top - part.top + scrollTopOf(a);
    return within(left, top, scrollWidthOf(a), scrollHeightOf(a)) && onPage(a, part, w);
  }
  return false;
}

function inView(points: Point[], w: Window): Point[] {
  return points.filter(([x, y]) => x >= 0 && x < w.innerWidth && y >= 0 && y < w.innerHeight);
}

/** An element, or the frame around it, with the points in its middle that are in view. */
interface Level {
  w: Window;
  e: HTMLElement;
  points: Point[];
}

/**
 * The element in its document, and then the frames around that as long as they have the same
 * origin.
 */
function* levels(e: HTMLElement): Generator<Level> {
  const box = boxOf(e);
  const y = box.top + box.height / 2;
  let points: Point[] = [
    [box.left + box.width / 2, y],
    [box.left + box.width / 4, y],
  ];
  points = inView(points, window);
  yield { w: window, e, points };
  let w: Window = window;
  for (let frame = frameOf(w); frame; frame = frameOf(w)) {
    w = w.parent;
    const { left, top, width } = boxOf(frame);
    const scale = width / frame.offsetWidth;
    const { clientLeft, clientTop } = frame;
    const out = points.map(
      ([x, y]): Point => [left + (clientLeft + x) * scale, top + (clientTop + y) * scale],
    );
    points = inView(out, w);
    yield { w, e: frame, points };
  }
}

/**
 * Whether the user can see an element. One that must be scrolled to counts as seen. What lets
 * clicks through is not looked at here: `veiled` does that.
 */
function sight(of: HTMLElement, width = NARROW, height = FLAT): Sight {
  for (const { w, e, points } of levels(of)) {
    const own = e === of;
    if (!drawn(e, w, own ? width : NARROW, own ? height : FLAT)) return 'hidden';
    const reached = (p: Point): boolean => (own ? reaches(p, e) : elementAt(w.document, p) === e);
    if (points.length === 0 || points.some(reached)) continue;
    return own && cutOff(e, points) ? 'hidden' : 'covered';
  }
  return 'seen';
}

/** Whether a part of the page that hides what sticks out of it shows none of these points. */
function cutOff(e: Element, points: Point[]): boolean {
  for (let a = around(e); a; a = around(a)) {
    if (getComputedStyle(a).overflow === 'visible') continue;
    const { left, right, top, bottom } = boxOf(a);
    if (points.every(([x, y]) => x < left || x > right || y < top || y > bottom)) return true;
  }
  return false;
}

/** Whether a click at this point is one on the field, or on its label. */
function reaches(p: Point, field: HTMLElement): boolean {
  const hit = elementAt(document, p);
  if (!hit || hit === field) return hit === field;
  const label = Element.prototype.closest.call(hit, 'label');
  return label instanceof HTMLLabelElement && label.control === field;
}

/**
 * Whether something lies over an element that lets clicks through to it, and so does not answer to
 * `elementFromPoint`. Only what has a colour counts: nobody can tell from here how much a picture
 * covers, and pages lay snow, lines and labels over their fields.
 */
function veiled(of: HTMLElement): boolean {
  for (const { w, e, points } of levels(of)) {
    const everything = elements(w.document);
    const left = ([x, y]: Point): number => {
      const over = everything.filter((a) => {
        const box = boxOf(a);
        if (x < box.left || x > box.right || y < box.top || y > box.bottom) return false;
        const { pointerEvents, visibility } = w.getComputedStyle(a);
        return pointerEvents === 'none' && visibility === 'visible' && isOver(a, e, w, everything);
      });
      return over.reduce((rest, a) => rest * (1 - colour(a, w)), 1);
    };
    if (points.length > 0 && points.every((p) => left(p) < FAINT)) return true;
  }
  return false;
}

/** How much an element's own colour covers: 0 for nothing, 1 for everything. */
function colour(e: Element, w: Window): number {
  const { backgroundColor: c } = w.getComputedStyle(e);
  const [, last = '1', percent] = /(?:^rgba\(.*,|\/)\s*([\d.e+-]+)(%?)\)$/.exec(c) ?? [];
  return (Number(last) / (percent ? 100 : 1)) * strength(e, w);
}

/** Whether one element is drawn over another one (CSS 2, appendix E). */
function isOver(a: Element, b: Element, w: Window, everything: Element[]): boolean {
  const [over, under] = [layers(a, w), layers(b, w)];
  let n = 0;
  while (over[n] && over[n]?.e === under[n]?.e) n += 1;
  const [p, q] = [over[n], under[n]];
  // What has no layer of its own lies over those with a negative number, and under all others.
  if (!p || !q) return p ? p.z >= 0 : !!q && q.z < 0;
  return p.z === q.z ? everything.indexOf(p.e) > everything.indexOf(q.e) : p.z > q.z;
}

/** The layers that an element is in, the outermost first, with their `z-index`. */
function layers(of: Element, w: Window): { e: Element; z: number }[] {
  const found: { e: Element; z: number }[] = [];
  for (let e: Element | null = of; e; e = around(e)) {
    // The browser draws these over the whole page.
    if (e.matches(':popover-open, :modal, :fullscreen')) return [{ e, z: Infinity }, ...found];
    const s = w.getComputedStyle(e);
    const outside = around(e);
    const item = !!outside && /flex|grid/.test(w.getComputedStyle(outside).display);
    const placed = s.position !== 'static';
    const z = (placed || item) && s.zIndex !== 'auto' ? Number(s.zIndex) : null;
    const own =
      z !== null ||
      /fixed|sticky/.test(s.position) ||
      s.opacity !== '1' ||
      s.mixBlendMode !== 'normal' ||
      s.isolation === 'isolate' ||
      /paint|layout|strict|content/.test(s.contain) ||
      [s.transform, s.translate, s.rotate, s.scale, s.perspective].some((v) => v !== 'none') ||
      [s.filter, s.backdropFilter, s.clipPath, s.maskImage].some((v) => v && v !== 'none');
    // One that is only placed holds what stands in it, but no other layers.
    if (own || (placed && found.length === 0)) found.unshift({ e, z: z ?? 0 });
  }
  return found;
}

// ---- The login form ----

const NAMES = ['text', 'email', 'tel'];
const TYPED = [...NAMES, 'password', 'number'];

/** The form of a field or button: also one around the element whose shadow tree holds it. */
function formOf(of: Element): HTMLFormElement | null {
  if ((of instanceof HTMLInputElement || of instanceof HTMLButtonElement) && of.form) return of.form;
  let e: Element | null = of;
  while (e && !(e instanceof HTMLFormElement)) e = around(e);
  return e;
}

/** The form that counts in this document, or why there is none. */
function find(): Form | Exclude<State, 'login' | 'new'> {
  /** Forms with a password field that the user sees and cannot type into yet. */
  const shut = new Set<HTMLFormElement | null>();
  const forms = new Map<HTMLFormElement | null, [HTMLInputElement, Sight][]>();
  for (const e of all('input')) {
    const field = e as HTMLInputElement;
    if (!TYPED.includes(field.type) || field.matches(':disabled')) continue;
    const s = sight(field);
    if (field.readOnly) {
      if (s === 'seen' && field.type === 'password') shut.add(formOf(field));
      continue;
    }
    if (s === 'hidden') continue;
    const form = formOf(field);
    forms.set(form, [...(forms.get(form) ?? []), [field, s]]);
  }
  const readAll = (counts: (field: HTMLInputElement, s: Sight) => boolean): Read[] =>
    [...forms]
      .filter(([form]) => !shut.has(form))
      .map(([form, all]) => {
        const read = readForm(form, all.flatMap(([f, s]) => (counts(f, s) ? [f] : [])));
        if (typeof read === 'string') return read;
        const { username, password, code = [], fresh } = read;
        const used = [password, ...code, ...fresh].filter((f) => !!f);
        if (username && used.length === 0) used.push(username);
        const covered = (f: HTMLInputElement): boolean =>
          all.some(([g, s]) => g === f && s === 'covered') || veiled(f);
        return { ...read, covered: used.some(covered) };
      });
  // A covered password field counts: without it, its form would pass for the first step of a login.
  const read = readAll((f, s) => s === 'seen' || f.type === 'password');
  const ofKind = (all: Read[], kind: Form['kind']): Form[] =>
    all.filter((f) => typeof f === 'object').filter((f) => f.kind === kind);
  const found = ofKind(read, 'login');
  // Beside a login form, one for a new password counts only if the user is in it.
  const fresh = ofKind(read, 'new');
  const [here, second] = fresh.filter((f) => f.chosen && !f.covered);
  if (here && !second && !found.some((f) => f.chosen)) return here;
  const best = found.filter((f) => f.rank === Math.max(...found.map((g) => g.rank)));
  const free = best.filter((f) => !f.covered);
  const form = choose(free);
  if (form) return form;
  if (free.length > 1) return 'several';
  if (best.length > 0 || ofKind(readAll(() => true), 'login').length > 0) return 'covered';
  if (read.includes('unsure')) return 'unsure';
  const [only, more] = fresh.filter((f) => !f.covered);
  if (only) return more ? 'several' : only;
  return fresh.length > 0 ? 'covered' : 'none';
}

/** Of several login forms: the one the user is in, or the only one that names its field. */
function choose(found: Form[]): Form | undefined {
  if (found.length < 2) return found[0];
  const [here, second] = found.filter((f) => f.chosen);
  if (here && !second) return here;
  const named = found.filter((f) => f.password && hints(f.password).includes('current-password'));
  return named.length === 1 ? named[0] : undefined;
}

type Read = Form | 'unsure' | 'none';

function readForm(form: HTMLFormElement | null, fields: HTMLInputElement[]): Read {
  const roles = new Map<HTMLInputElement, Role>();
  for (const f of fields) if (f.type === 'password') roles.set(f, roleOf(f));
  const code = codeOf(fields);
  // A field for a one-time code may hide what is typed, too.
  const passwords = [...roles].filter(([f, role]) => role !== 'code' && !code?.includes(f));
  const names = fields.filter(
    (f) => NAMES.includes(f.type) && !code?.includes(f) && !isCode(f) && !isSearch(f),
  );
  const at = activeIn(document);
  // Also on the form's button: a press on it takes the focus along.
  const inside = fields.some((f) => f === at) || (form !== null && isIn(at, form));
  const chosen = inside && framesChosen();
  const all = { kind: 'login', element: form, fresh: [], chosen } as const;

  const [first] = passwords;
  if (first) {
    const password = currentOf(passwords, form);
    if (password === 'unsure') return password;
    const isNew = password === 'new';
    const top = isNew ? first[0] : password;
    const before = names.filter((f) => fields.indexOf(f) < fields.indexOf(top));
    const username = usernameOf(before);
    const fresh = freshOf(passwords.filter(([f]) => f !== password), isNew);
    if (isNew) return { ...all, kind: 'new', username, fresh, rank: 0 };
    return { ...all, username, password, code, fresh, rank: 3 };
  }
  if (code) return { ...all, code, rank: 3 };
  // The first step of a login: it asks for the user name alone.
  if (isSignUp(form)) return 'none';
  const named = names.findLast((f) => hints(f).includes('username'));
  if (named) return { ...all, username: named, rank: 2 };
  const [only, more] = names;
  if (only && !more && isLoginName(only, form)) return { ...all, username: only, rank: 1 };
  return 'none';
}

/** Whether an element is in this form, also from inside a shadow tree. */
function isIn(e: Element | null, form: HTMLFormElement): boolean {
  for (let a = e; a; a = around(a)) if (a === form) return true;
  return false;
}

/** Whether the user is in this document, as the documents around it see it. */
function framesChosen(): boolean {
  let w: Window = window;
  for (let frame = frameOf(w); frame; frame = frameOf(w)) {
    w = w.parent;
    if (activeIn(w.document) !== frame) return false;
  }
  return true;
}

/**
 * The field for the current password. Forms for signing up have none, and those for changing the
 * password have others beside it. If it is not certain which one it is, none is taken.
 */
function currentOf(
  passwords: [HTMLInputElement, Role][],
  form: HTMLFormElement | null,
): HTMLInputElement | 'new' | 'unsure' {
  const of = (role: Role): HTMLInputElement[] =>
    passwords.filter(([, r]) => r === role).map(([f]) => f);
  const [current, second] = of('current');
  if (current) return second ? 'unsure' : current;
  const [first] = passwords;
  if (first && passwords.length === 1) {
    // "Confirm your password" alone asks for the current one.
    const fresh = first[1] === 'new' || hints(first[0]).includes('new-password');
    return fresh || isSignUp(form) ? 'new' : first[0];
  }
  const [plain, another] = of('plain');
  if (another) return isSignUp(form) ? 'new' : 'unsure';
  return plain && of('new').length > 0 ? plain : 'new';
}

/**
 * The field for a new password, and the one that repeats it. `isNew`: the form asks for no
 * current password. None if there are others that it cannot tell apart from them.
 */
function freshOf(others: [HTMLInputElement, Role][], isNew: boolean): HTMLInputElement[] {
  const [first, second, more] = others;
  if (!first || more) return [];
  const roles = [first[1], second?.[1]].join(' ').trim();
  const certain = ['new', 'new new', 'new repeat', 'plain repeat'];
  // On a form for a new account every password is a new one.
  if (isNew) certain.push('plain', 'plain plain', 'repeat', 'repeat repeat');
  return certain.includes(roles) ? others.map(([f]) => f) : [];
}

/** The field for the user name: the one that says so, or the last one before the password. */
function usernameOf(before: HTMLInputElement[]): HTMLInputElement | undefined {
  return (
    before.findLast((f) => hints(f).includes('username')) ??
    before.findLast((f) => hints(f).includes('email')) ??
    before.findLast(isUserName) ??
    before.at(-1)
  );
}

/** The field for a one-time code, or its fields if there is one for each digit. */
function codeOf(fields: HTMLInputElement[]): HTMLInputElement[] | undefined {
  const named = fields.filter(isCode);
  const digits = fields.filter((f) => f.maxLength === 1);
  // The first one may take a whole code, for pasting.
  const [first] = named;
  const [second] = digits;
  if (first && second && first.maxLength !== 1) {
    if (fields.indexOf(second) === fields.indexOf(first) + 1) digits.unshift(first);
  }
  if (digits.length >= 6 && digits.length <= 8) {
    if (digits.some(isCode) || digits.every(isNumber)) return digits;
  }
  const whole = named.filter((f) => f.maxLength !== 1);
  return whole.length === 1 ? whole : undefined;
}

// ---- Writing ----

/**
 * Writes one field, as if typed. The page's own code can run while the field gets the focus and
 * when the events arrive, but not between `still` and the write.
 */
function write(field: HTMLInputElement, value: string, still: () => boolean): boolean {
  field.focus({ preventScroll: true });
  if (!still()) return false;
  field.value = value;
  const written = field.value === value;
  const init = { bubbles: true, composed: true };
  field.dispatchEvent(new InputEvent('input', { ...init, inputType: 'insertReplacementText' }));
  field.dispatchEvent(new Event('change', init));
  return written;
}

/** Sites that a frame large enough for a login form belongs to, the largest frame first. */
function others(): string[] {
  const found: [size: number, origin: string][] = [];
  for (const e of all('iframe')) {
    const frame = e as HTMLIFrameElement;
    if (!URL.canParse(frame.src)) continue;
    const { protocol, origin } = new URL(frame.src);
    if (protocol !== 'https:' || origin === self.origin) continue;
    // Without its own origin, a frame's document has none that a login could match.
    if (frame.hasAttribute('sandbox') && !frame.sandbox.contains('allow-same-origin')) continue;
    if (sight(frame, 150, 100) !== 'seen') continue;
    found.push([frame.offsetWidth * frame.offsetHeight, origin]);
  }
  found.sort(([a], [b]) => b - a);
  return [...new Set(found.map(([, origin]) => origin))].slice(0, 3);
}

function survey(): Survey {
  const where = place();
  const form = find();
  const found = typeof form === 'object';
  const { username, password, code } = found && form.kind === 'login' ? form : {};
  const { fresh, rank, chosen } = found ? form : { fresh: [], rank: 0, chosen: false };
  const limits = fresh.map((f) => f.maxLength).filter((n) => n > 0 && n <= 0xffff);
  // A sandboxed document and one that a page wrote itself have an address, but not this origin.
  const own = location.protocol === 'https:' && self.origin === location.origin;
  return {
    origin: own ? self.origin : 'null',
    place: where,
    state: found ? form.kind : form,
    username: !!username,
    password: !!password,
    code: !!code,
    fresh: fresh.length > 0,
    maxLength: limits.length > 0 ? Math.min(...limits) : 0,
    rank,
    chosen,
    others: where === 'page' ? others() : [],
  };
}

/** The form's fields now: the page may have changed since the last look. */
function now(): Partial<Form> {
  const form = find();
  return typeof form === 'object' ? form : {};
}

/** The user name that a form names only for password managers, as the second step of a login may. */
function hiddenName({ element }: Form): string {
  const named = all('input').map((e) => e as HTMLInputElement);
  const of = (f: HTMLInputElement): boolean =>
    [...NAMES, 'hidden'].includes(f.type) && hints(f).includes('username') && formOf(f) === element;
  return named.find((f) => of(f) && f.value !== '')?.value ?? '';
}

/** A button that stands in no form may belong to this one. A field may not. */
function sentBy(by: Element, { element }: Form): boolean {
  const own = formOf(by);
  const isField = by instanceof HTMLInputElement && !/button|submit|image/.test(by.type);
  return own === element || (own === null && !isField);
}

function typed(by?: Element): Typed | null {
  const form = find();
  if (typeof form !== 'object' || (by && !sentBy(by, form))) return null;
  const [fresh = '', ...repeated] = form.fresh.map((f) => f.value);
  return {
    username: (form.username ? form.username.value : hiddenName(form)).trim(),
    password: form.password?.value ?? '',
    fresh: repeated.every((v) => v === fresh) ? fresh : '',
  };
}

function fill(values: Values): Written {
  const written = { username: false, password: false, code: false, fresh: false };
  const first = now();
  // Without a new password, there is nothing to write into a form that only asks for one.
  if (first.kind === 'new' && values.fresh === undefined) return written;
  const top = first.password ?? first.username ?? first.code?.[0] ?? first.fresh?.[0];
  top?.scrollIntoView({ block: 'nearest', behavior: 'instant' });
  const { username, password, code, fresh } = now();
  if (username && values.username !== undefined) {
    written.username = write(username, values.username, () => now().username === username);
  }
  if (password && values.password !== undefined) {
    // Seen, and still a password field: `find` takes no other.
    written.password = write(password, values.password, () => now().password === password);
  }
  if (code && values.code !== undefined) {
    const parts = code.length > 1 ? [...values.code] : [values.code];
    written.code =
      parts.length === code.length &&
      code.every((f, n) => write(f, parts[n] ?? '', () => now().code?.[n] === f));
  }
  const made = values.fresh;
  if (fresh?.length && made !== undefined) {
    written.fresh = fresh.every((f, n) => write(f, made, () => now().fresh?.[n] === f));
  }
  return written;
}

(globalThis as unknown as { argPage: ArgPage }).argPage = { place, survey, typed, fill };
