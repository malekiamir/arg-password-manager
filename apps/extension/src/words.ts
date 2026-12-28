// What a field is for, from its `autocomplete` and, where a page does not say, from its names and
// its label. English, Italian, German, French and Spanish; elsewhere `autocomplete` has to do.
//
// A wrong guess about a user name or a one-time code is only a nuisance. For a password the guess
// decides between `current` and `new`, and src/page.ts writes nothing if that is not clear.

export type Role = 'current' | 'new' | 'repeat' | 'plain' | 'code';

export function hints(field: HTMLInputElement): string[] {
  return (field.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/);
}

/** Small letters without marks, and one space for everything else: `newPassword` is `new password`. */
export function words(...texts: (string | null | undefined)[]): string {
  return texts
    .map((t) => (t ?? '').slice(0, 200))
    .join(' ')
    .replace(/([a-z\d])([A-Z])/g, '$1 $2')
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z\d]+/g, ' ');
}

function about(field: HTMLInputElement): string {
  const of = (name: string): string | null => field.getAttribute(name);
  const labels = Array.from(field.labels ?? [], (l) => l.textContent);
  return words(of('name'), of('id'), of('placeholder'), of('aria-label'), ...labels);
}

const attribute = (e: Element, name: string): string | null =>
  Element.prototype.getAttribute.call(e, name);

/** What a form calls itself, and what its button says. */
function aboutForm(form: HTMLFormElement | null): string {
  if (!form) return '';
  const buttons = 'button:not([type=button]):not([type=reset]), input[type=submit]';
  const sent = Array.from(Element.prototype.querySelectorAll.call(form, buttons), (b) =>
    b instanceof HTMLInputElement ? b.value : b.textContent,
  );
  const path = attribute(form, 'action')?.split(/[?#]/)[0];
  return words(...['id', 'name', 'aria-label'].map((n) => attribute(form, n)), path, ...sent);
}

const REPEAT =
  /\b(confirm|repeat|again|verify|retype|re ?enter|conferma|ripeti|bestatig|wiederhol|repet|repit)/;
const NEW = /\b(new|nuova|neue|nouveau|nueva|choose|create|scegli|crea)/;
const CURRENT = /\b(current|old|existing|attuale|vecchia|aktuell|alte|actuel|ancien|actual|antigua)/;
const CODE =
  /\b(t?otp|otc|2fa|mfa|two factor|one time|authenticat\w+ code|(verification|security|login) code|codice (di )?(verifica|sicurezza|accesso)|einmal\w*|(bestatigungs|sicherheits)code|code de (verification|securite)|codigo de (verificacion|seguridad))/;
/** Codes that are something else: of a card, an address, a voucher. */
const OTHER_CODE = /\b(card|carta|cvc|cvv|csc|zip|post|promo|coupon|gift|voucher|discount|sconto)/;
const USER =
  /\b(user|login|e ?mail|mail|account|member|customer|utente|codice cliente|benutzer|kunden|konto|identif|usuario|correo|phone|telefono|telefon|cellulare|mobile)/;
const LOGIN =
  /\b(log ?in|log ?on|sign ?in|sign ?on|sso|auth|oauth|idp|identity|session|acced|accesso|anmeld|einlogg|connexion|connecter|iniciar)/;
const SIGN_UP =
  /\b(sign ?up|regist|join|enrol|create (an? |your )?(new )?account|crea (un )?account|iscri|inscri|creer|crear)/;
/** What else a button says that sends a form with a password. */
const SEND =
  /\b(continue|next|submit|send|save|change|update|confirm|continua|avanti|invia|salva|cambia|aggiorna|conferma|weiter|senden|speichern|andern|continuer|suivant|envoyer|enregistrer|modifier|valider|continuar|siguiente|enviar|guardar|cambiar)/;
const NOT_LOGIN = /\b(search|cerca|suche|recherche|buscar|newsletter|subscri|abonn|contact|coupon|promo)/;

export function roleOf(password: HTMLInputElement): Role {
  const hinted = hints(password);
  if (hinted.includes('one-time-code')) return 'code';
  if (hinted.includes('current-password')) return 'current';
  const text = about(password);
  if (REPEAT.test(text)) return 'repeat';
  if (hinted.includes('new-password') || NEW.test(text)) return 'new';
  if (isCode(password)) return 'code';
  return CURRENT.test(text) ? 'current' : 'plain';
}

export function isCode(field: HTMLInputElement): boolean {
  if (hints(field).includes('one-time-code')) return true;
  const text = about(field);
  return CODE.test(text) && !OTHER_CODE.test(text);
}

export function isNumber(field: HTMLInputElement): boolean {
  return ['tel', 'number'].includes(field.type) || field.inputMode === 'numeric';
}

export function isSearch(field: HTMLInputElement): boolean {
  const role = field.getAttribute('role') ?? '';
  return ['searchbox', 'combobox'].includes(role) || /\b(search|cerca)/.test(about(field));
}

export function isUserName(field: HTMLInputElement): boolean {
  return field.type === 'email' || USER.test(about(field));
}

/** Whether a click on it sends a form: a button that does so by itself, or one that says so. */
export function sends(e: Element): boolean {
  if (!Element.prototype.matches.call(e, 'button, input, a, [role=button]')) return false;
  if (e instanceof HTMLButtonElement || e instanceof HTMLInputElement) {
    if (['submit', 'image'].includes(e.type) && e.form) return true;
    if (e instanceof HTMLInputElement && e.type !== 'button') return false;
  }
  // The words of a button in a shadow tree may stand outside it.
  const root = Node.prototype.getRootNode.call(e);
  const outside = root instanceof ShadowRoot ? root.host.textContent : '';
  const text = e instanceof HTMLInputElement ? e.value : e.textContent.trim() || outside;
  const says = words(text, attribute(e, 'aria-label'));
  return LOGIN.test(says) || SIGN_UP.test(says) || SEND.test(says);
}

/** A form for a new account, by its own words, or by the page's address if they say nothing. */
export function isSignUp(form: HTMLFormElement | null): boolean {
  const own = aboutForm(form);
  const says = SIGN_UP.test(own) || LOGIN.test(own) ? own : words(location.pathname);
  return SIGN_UP.test(says) && !LOGIN.test(says);
}

/** Whether a form's only field is the user name of a login that has a second step. */
export function isLoginName(field: HTMLInputElement, form: HTMLFormElement | null): boolean {
  const own = aboutForm(form);
  if (!isUserName(field) || NOT_LOGIN.test(`${own} ${about(field)}`)) return false;
  const address = words(location.hostname, location.pathname);
  return LOGIN.test(own) || LOGIN.test(address) || /^accounts?\./.test(location.hostname);
}
