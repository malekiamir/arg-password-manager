// The popup of the toolbar button (docs/m3/DESIGN.md section 4.6). It opens on the user's press,
// looks at the page, and asks Arg which logins match, and whether a typed one is new. It never
// shows a password. Everything is there before it shows anything, so that no button moves away
// from under the mouse.

import { type ComponentChildren, render } from 'preact';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';

import { Session, showArg, Trouble, type Why } from './channel';
import { agreed, ask } from './frame';
import type { Typed } from './page';
import { addressOf, create, fill, type Filled, type Made, missing, renew, wanted } from './press';
import { add, ALL, patternOf, sync } from './sites';
import { load } from './store';
import { type Cannot, look, type Page, read, watch } from './tab';
import { CANNOT, FORM, MADE, MISSING, PROBLEM, WHY } from './texts';
import { fits, loginIn, mark, marked, type TypedLogin } from './typed';
import {
  Field,
  type Login,
  type LoginRef,
  type Match,
  type Offer,
  type Problem,
  type Request,
} from './wire';

/** What Arg says about a page. */
interface Found {
  session: Session;
  page: Page;
  match: Match;
  /** What the page's form holds. */
  typed: Typed;
  /** The login in it, if Arg does not have it. `changes`: the one whose password it would be. */
  unknown: { login: TypedLogin; changes: Login | null } | null;
  /** The sites on which Arg asks by itself. */
  sites: string[];
}

/** Typed logins that pages have sent before, and that wait for the user. */
interface Waiting {
  session: Session;
  offers: Offer[];
}

type View =
  | { at: 'loading' }
  | { at: 'connect'; text: string }
  | { at: 'cannot'; why: Cannot; waiting?: Waiting }
  | { at: 'trouble'; why: Why }
  | { at: 'problem'; problem: Problem }
  | { at: 'answer'; found: Found; waiting: Waiting };

const NOTHING: Typed = { username: '', password: '', fresh: '' };

/** `asked`: the frame of another site that the user has just agreed to. */
async function start(asked: string | null): Promise<View> {
  // Any other extension can open this page in a tab or a window, and put that under the user's
  // fingers. Only the browser opens the button's popup.
  if (!chrome.extension.getViews({ type: 'popup' }).includes(window)) return { at: 'cannot', why: 'no_popup' };
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const record = await load();
  if (!record) return { at: 'connect', text: 'This browser is not connected to Arg yet.' };
  const sites = await sync(true);
  let page = tab ? await look(tab) : { cannot: 'no_web_page' as const };
  if (tab && !('cannot' in page)) {
    const frame = asked ?? (await agreed(page));
    if (frame !== null) page = await look(tab, frame);
  }
  const some = await marked();
  if ('cannot' in page && !some) return { at: 'cannot', why: page.cannot };
  let session: Session;
  try {
    session = await Session.open(record);
  } catch (e) {
    // Arg has forgotten what waited.
    if (e instanceof Trouble && e.why === 'locked') await mark(0);
    return trouble(e);
  }
  try {
    return await questions(session, page, sites, some);
  } catch (e) {
    session.close();
    return trouble(e);
  }
}

/** Whether a typed login waits already, from the same page and with the same user name. */
const isIn = (offers: Offer[], page: Page, login: TypedLogin): boolean =>
  offers.some((o) => o.host === hostOf(page) && o.username === login.username);

async function questions(
  session: Session,
  page: Page | { cannot: Cannot },
  sites: string[],
  some: boolean,
): Promise<View> {
  const waits = async (): Promise<Waiting> => {
    const answer = await session.ask({ type: 'offers' });
    if ('problem' in answer) return { session, offers: [] };
    await mark(answer.done.length);
    return { session, offers: answer.done };
  };
  let waiting: Waiting = some ? await waits() : { session, offers: [] };
  if ('cannot' in page) {
    if (waiting.offers.length > 0) return { at: 'cannot', why: page.cannot, waiting };
    session.close();
    return { at: 'cannot', why: page.cannot };
  }
  const address = addressOf(page);
  const answer = await session.ask({ type: 'match', address });
  if ('problem' in answer) {
    session.close();
    return { at: 'problem', problem: answer.problem };
  }
  const match = answer.done;
  const found: Found = { session, page, match, typed: NOTHING, unknown: null, sites };
  // A page that may only pose as another one gets nothing but the warning.
  const { state } = page.form;
  if (match.lookAlike === null && (state === 'login' || state === 'new')) {
    if (page.frame === null) await watch(page);
    found.typed = (await read(page)) ?? NOTHING;
    const login = loginIn(found.typed);
    if (login && isIn(waiting.offers, page, login)) {
      // What the user has typed since counts, and there is one question for both.
      await session.ask({ type: 'offer', address, ...login });
      waiting = await waits();
    } else if (login) {
      found.unknown = await compare(session, page, login);
    }
  }
  return { at: 'answer', found, waiting };
}

/** Asks Arg about a typed login. `null` if Arg has it. */
async function compare(session: Session, page: Page, login: TypedLogin): Promise<Found['unknown']> {
  const { username, oldPassword, password } = login;
  const check = async (password: string) => {
    const answer = await session.ask({ type: 'check', address: addressOf(page), username, password });
    return 'done' in answer ? answer.done : null;
  };
  // A form that changes the password may not say whose it is. The old password does.
  if (oldPassword !== '' && oldPassword !== password) {
    const old = await check(oldPassword);
    if (old?.state === 'known') return { login, changes: old.login };
  }
  const now = await check(password);
  return now === null || now.state === 'known' ? null : { login, changes: now.login };
}

/** The address that counts (08 section 2.5). */
function hostOf(page: Page): string {
  return new URL(page.frame ?? page.origin).host;
}

function trouble(e: unknown): View {
  const why = e instanceof Trouble ? e.why : 'broken';
  const connect = why === 'not_paired' || why === 'not_allowed';
  return connect ? { at: 'connect', text: WHY[why] } : { at: 'trouble', why };
}

function openConnectPage(): void {
  void chrome.tabs.create({ url: chrome.runtime.getURL('connect.html') }).then(() => close());
}

function App() {
  const [view, setView] = useState<View>({ at: 'loading' });
  const again = (frame: string | null = null): void => {
    setView({ at: 'loading' });
    void start(frame).then(setView, (e: unknown) => setView(trouble(e)));
  };
  useEffect(() => again(), []);
  return (
    <>
      <main>
        <Content view={view} setView={setView} again={again} />
      </main>
      <footer>
        <span class="host">
          {view.at === 'answer' ? new URL(view.found.page.origin).host : ''}
        </span>
        <button type="button" class="link" onClick={openConnectPage}>
          Connection
        </button>
      </footer>
    </>
  );
}

interface ContentProps {
  view: View;
  setView: (v: View) => void;
  again: (frame?: string) => void;
}

function Content(props: ContentProps) {
  const { view, setView, again } = props;
  const openArg = (): void => {
    void showArg().then(
      () => close(),
      (e: unknown) => setView(trouble(e)),
    );
  };
  switch (view.at) {
    case 'loading':
      return <p class="muted">Asking Arg…</p>;
    case 'connect':
      return (
        <Message text={view.text}>
          <Main onClick={openConnectPage}>Connect this browser to Arg</Main>
        </Message>
      );
    case 'cannot':
      return (
        <>
          {view.waiting && <Questions {...view.waiting} fail={(e) => setView(trouble(e))} />}
          <Message text={CANNOT[view.why]}>
            {view.why === 'moving' && <Main onClick={() => again()}>Try again</Main>}
          </Message>
        </>
      );
    case 'trouble':
      return (
        <Message text={WHY[view.why]}>
          {view.why === 'locked' ? (
            <Main onClick={openArg}>Open Arg</Main>
          ) : (
            <Main onClick={() => again()}>Try again</Main>
          )}
        </Message>
      );
    case 'problem':
      return (
        <Message text={PROBLEM[view.problem]}>
          {view.problem === 'limit' && <Main onClick={openArg}>Open Arg</Main>}
        </Message>
      );
    case 'answer':
      return (
        <>
          <Questions {...view.waiting} fail={(e) => setView(trouble(e))} />
          <Answer {...view.found} again={again} fail={(e) => setView(trouble(e))} />
        </>
      );
  }
}

function Message(props: { text: string; children?: ComponentChildren }) {
  return (
    <>
      <p role="status">{props.text}</p>
      {props.children}
    </>
  );
}

/** The one button of a message. Enter presses it. */
function Main(props: { onClick: () => void; children: string }) {
  const button = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => button.current?.focus(), []);
  return (
    <button type="button" class="primary" ref={button} onClick={props.onClick}>
      {props.children}
    </button>
  );
}

/** Runs one request at a time and shows what it says. */
function useRun(fail: (e: unknown) => void) {
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const run = (f: () => Promise<string | null>): void => {
    if (busy) return;
    setBusy(true);
    setNote('');
    f()
      .then((text) => text !== null && setNote(text), fail)
      .finally(() => setBusy(false));
  };
  return { note, busy, run };
}

type Run = ReturnType<typeof useRun>['run'];

interface AnswerProps extends Found {
  again: (frame?: string) => void;
  fail: (e: unknown) => void;
}

function says(filled: Exclude<Filled, 'filled'>): string {
  if (filled === 'changed') return 'Arg could not fill every field. Look at the form, then try again.';
  return 'missing' in filled ? MISSING[filled.missing] : PROBLEM[filled.problem];
}

function Answer(props: AnswerProps) {
  const { session, page, match, typed, unknown, again, fail } = props;
  const { note, busy, run } = useRun(fail);
  const [made, setMade] = useState<{ what: Made; renewed: boolean }>();
  const site = new URL(page.origin).host;
  const host = hostOf(page);

  const fillWith = (login: Login): void =>
    run(async () => {
      const filled = await fill(session, page, login);
      if (filled !== 'filled') return says(filled);
      close();
      return null;
    });

  const copy = (login: LoginRef, field: Field): void =>
    run(async () => {
      const answer = await session.ask({ type: 'copy', address: addressOf(page), login, field });
      return 'problem' in answer ? PROBLEM[answer.problem] : 'Copied. Arg clears the clipboard.';
    });

  const addHere = (login: Login): void =>
    run(async () => {
      const address = addressOf(page);
      const answer = await session.ask({ type: 'add_address', address, login: login.login });
      if ('problem' in answer) return PROBLEM[answer.problem];
      session.close();
      again(page.frame ?? undefined);
      return null;
    });

  const lookInto = (frame: string): void => {
    // The browser counts this as the user's press only if nothing comes before it.
    const answer = ask(page, frame);
    run(async () => {
      if (!(await answer)) return 'Without access Arg cannot fill there.';
      session.close();
      again(frame);
      return null;
    });
  };

  const make = (login: Login | null, username = ''): void =>
    run(async () => {
      const what = login
        ? await renew(session, page, typed, login)
        : await create(session, page, typed, username);
      if (typeof what === 'object' && 'problem' in what) {
        return what.problem === 'not_available' ? MADE.not_available : PROBLEM[what.problem];
      }
      if (what === 'changed') return MADE.changed;
      setMade({ what, renewed: login !== null });
      return null;
    });

  if (made) {
    return (
      <Finished {...made} note={note} busy={busy} copy={(login) => copy(login, Field.password)} />
    );
  }
  const { state, fresh } = page.form;
  const clear = match.lookAlike === null;
  // A new password that the user has typed is theirs: Arg offers to save it, not another one.
  const renewable = fresh && typed.fresh === '' && clear;
  const nothing = match.logins.length + match.sameDomain.length === 0 && clear;
  return (
    <>
      {page.frame !== null && (
        <p>
          This form belongs to <b>{host}</b>, inside <b>{site}</b>.
        </p>
      )}
      {unknown && (
        <Question
          host={host}
          username={unknown.login.username}
          changes={unknown.changes}
          first={nothing}
          busy={busy}
          run={run}
          save={saveTyped(session, page, unknown.login.password)}
          update={(login) => {
            const { password } = unknown.login;
            return session.ask({ type: 'update', address: addressOf(page), login, password });
          }}
        />
      )}
      {match.logins.length > 0 && (
        <>
          {state !== 'login' && <p class="note">{FORM[state]}</p>}
          <Logins
            page={page}
            logins={match.logins}
            busy={busy}
            fill={fillWith}
            copy={copy}
            renew={renewable ? (login) => make(login) : null}
          />
          {match.more && <p class="muted">There are more. Look in Arg.</p>}
        </>
      )}
      {match.sameDomain.map(({ entry, host: saved }) => (
        <div class="offer">
          <p>
            You have a login for <b>{saved}</b>. Use it on <b>{host}</b> too?
          </p>
          <Names login={entry} />
          <button
            type="button"
            disabled={busy || !entry.mayChange}
            title={entry.mayChange ? '' : 'You may not change this login.'}
            onClick={() => addHere(entry)}
          >
            Use it here too
          </button>
        </div>
      ))}
      {match.lookAlike !== null && (
        <p class="warn" role="alert">
          You have a login for <b>{match.lookAlike}</b>. This page is <b>{host}</b>. If you expected{' '}
          {match.lookAlike}, leave this page.
        </p>
      )}
      {nothing && !unknown && (
        <p role="status">
          Arg has no login for <b>{host}</b>.
          {state === 'login' &&
            page.frame === null &&
            ' Sign in as usual: Arg then marks its button, and you can save the login there.'}
        </p>
      )}
      {state === 'new' && renewable && (
        <Create
          text={match.logins.length > 0 ? 'Another account?' : 'New here?'}
          host={host}
          username={fits(typed.username) ? typed.username : ''}
          first={nothing}
          busy={busy}
          create={make}
        />
      )}
      {page.frame === null &&
        state === 'none' &&
        page.others.map((frame) => (
          <div class="offer">
            <p>
              This page shows a part of <b>{new URL(frame).host}</b> inside <b>{site}</b>. Is the login
              form there? Your browser asks for access to it, and Arg gives that back afterwards.
            </p>
            <button type="button" disabled={busy} onClick={() => lookInto(frame)}>
              Look there
            </button>
          </div>
        ))}
      {nothing && page.frame === null && (state === 'login' || state === 'new') && (
        <Always origin={page.origin} {...props} run={run} />
      )}
      <p class="note" role="status">
        {note}
      </p>
    </>
  );
}

/** After a new password: the window stays open and says what to do next. */
function Finished(props: {
  what: Made;
  renewed: boolean;
  note: string;
  busy: boolean;
  copy: (login: LoginRef) => void;
}) {
  const { what, renewed, note, busy, copy } = props;
  const saved = typeof what === 'object' && 'saved' in what ? what.saved : null;
  return (
    <>
      <p role="status">{saved ? MADE.saved : MADE.filled}</p>
      {renewed && <p class="muted">{MADE.history}</p>}
      {saved && (
        <button type="button" disabled={busy} onClick={() => copy(saved)}>
          Copy the password
        </button>
      )}
      <p class="note" role="status">
        {note}
      </p>
    </>
  );
}

/** The typed logins that wait. Answering one does not move the others. */
function Questions({ session, offers, fail }: Waiting & { fail: (e: unknown) => void }) {
  const { note, busy, run } = useRun(fail);
  if (offers.length === 0) return null;
  const settle = async (request: Extract<Request, { type: 'settle' }>): Promise<End | Login> => {
    const answer = await session.ask(request);
    const left = await session.ask({ type: 'offers' });
    if ('problem' in left) return answer;
    await mark(left.done.length);
    if ('done' in answer || answer.problem !== 'no_match') return answer;
    // The user gave it the user name of a login that Arg has, or its 5 minutes are over.
    const same = left.done.find(({ offer }) => offer.join() === request.offer.join());
    return same ? (same.changes ?? answer) : 'gone';
  };
  return (
    <>
      {offers.map(({ offer, host, username, changes }) => (
        <Question
          host={host}
          username={username}
          changes={changes}
          first={false}
          busy={busy}
          run={run}
          save={async (username) => settle({ type: 'settle', offer, decision: 'save', username })}
          update={() => settle({ type: 'settle', offer, decision: 'update', username: '' })}
          drop={() => settle({ type: 'settle', offer, decision: 'drop', username: '' })}
        />
      ))}
      <p class="note" role="status">
        {note}
      </p>
    </>
  );
}

/** What a request says that only changes something. */
type Done = { done: unknown } | { problem: Problem };
/** Or Arg has the login already, or no longer keeps what was typed. */
type End = Done | 'known' | 'gone';

/** Saves a typed login under the user name that the user gave it. */
const saveTyped =
  (session: Session, page: Page, password: string) =>
  async (username: string, before: string): Promise<End | Login> => {
    const address = addressOf(page);
    if (username !== before) {
      const answer = await session.ask({ type: 'check', address, username, password });
      if ('problem' in answer) return answer;
      if (answer.done.state === 'known') return 'known';
      if (answer.done.login) return answer.done.login;
    }
    return session.ask({ type: 'save', address, title: '', username, password });
  };

interface QuestionProps {
  host: string;
  username: string;
  changes: Login | null;
  /** Whether nothing else is there that Enter could mean. */
  first: boolean;
  busy: boolean;
  run: Run;
  /** Says instead which login already has that user name, or that Arg has the whole login. */
  save: (username: string, before: string) => Promise<End | Login>;
  update: (login: LoginRef) => Promise<End | Login>;
  drop?: () => Promise<End | Login>;
}

/** Whether to save a typed login, or to update the one that Arg has. */
function Question(props: QuestionProps) {
  const { host, username, first, busy, run, save, update, drop } = props;
  const [changes, setChanges] = useState(props.changes);
  const [name, setName] = useState(username);
  const [end, setEnd] = useState('');
  const button = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (first && !changes) button.current?.focus();
  }, []);

  const send = (f: () => Promise<End | Login>, says: string): void =>
    run(async () => {
      const answer = await f();
      if (answer === 'known') setEnd('Arg has it already');
      else if (answer === 'gone') setEnd('Arg has forgotten it');
      else if ('login' in answer) setChanges(answer);
      else if ('problem' in answer) return PROBLEM[answer.problem];
      else setEnd(says);
      return null;
    });
  const no = drop && (
    <button
      type="button"
      class="link"
      disabled={busy || end !== ''}
      onClick={() => send(drop, 'Not saved')}
    >
      No
    </button>
  );
  if (changes) {
    return (
      <div class="offer">
        <p>
          You typed another password for this login on <b>{host}</b>. Update it in Arg? The old one
          stays in its history.
        </p>
        <Names login={changes} />
        <div class="line">
          <button
            type="button"
            disabled={busy || end !== '' || !changes.mayChange}
            title={changes.mayChange ? '' : 'You may not change this login.'}
            onClick={() => send(() => update(changes.login), 'Updated')}
          >
            {end || 'Update'}
          </button>
          {no}
          {username === '' && end === '' && (
            <button type="button" class="link" disabled={busy} onClick={() => setChanges(null)}>
              It is another login
            </button>
          )}
        </div>
      </div>
    );
  }
  return (
    <form
      class="offer"
      onSubmit={(e) => {
        e.preventDefault();
        send(() => save(name.trim(), username), 'Saved');
      }}
    >
      <p>
        Save this login for <b>{host}</b> in Arg?
      </p>
      <UserName value={name} set={setName} disabled={end !== ''} />
      <div class="line">
        <button type="submit" ref={button} disabled={busy || end !== ''}>
          {end || 'Save'}
        </button>
        {no}
      </div>
    </form>
  );
}

function UserName(props: { value: string; set: (name: string) => void; disabled: boolean }) {
  return (
    <label>
      User name
      <input
        value={props.value}
        disabled={props.disabled}
        onInput={(e) => props.set(e.currentTarget.value)}
        autocomplete="off"
        autocapitalize="none"
        spellcheck={false}
        maxLength={250}
      />
    </label>
  );
}

interface CreateProps {
  text: string;
  host: string;
  username: string;
  first: boolean;
  busy: boolean;
  create: (login: null, username: string) => void;
}

function Create({ text, host, username, first, busy, create }: CreateProps) {
  const [name, setName] = useState(username);
  const form = useRef<HTMLFormElement>(null);
  useLayoutEffect(() => {
    if (first) form.current?.querySelector<HTMLElement>(username === '' ? 'input' : 'button')?.focus();
  }, []);
  return (
    <form
      class="offer"
      ref={form}
      onSubmit={(e) => {
        e.preventDefault();
        create(null, name.trim());
      }}
    >
      <p>
        {text} Arg creates a password for <b>{host}</b>, saves it, and puts it into the form.
      </p>
      <UserName value={name} set={setName} disabled={false} />
      <button type="submit" disabled={busy}>
        Create a password
      </button>
    </form>
  );
}

/** Switches the automatic question on for this site. The Connection page switches it off. */
function Always({ origin, sites, run }: { origin: string; sites: string[]; run: Run }) {
  const [on, setOn] = useState(sites.includes(ALL) || sites.includes(patternOf(origin)));
  const site = new URL(origin).host;
  if (on) return <p class="muted">When you sign in here, Arg asks whether to save the login.</p>;
  const start = (): void => {
    // The browser counts this as the user's press only if nothing comes before it.
    const answer = add(patternOf(origin), sites);
    run(async () => {
      if (!(await answer).includes(patternOf(origin))) return 'Without access Arg cannot ask by itself.';
      setOn(true);
      return null;
    });
  };
  return (
    <p>
      <button type="button" class="link" onClick={start}>
        Always ask to save logins on {site}
      </button>
    </p>
  );
}

function Names({ login }: { login: Login }) {
  return (
    <span class="names">
      <span class="title">{login.title || 'Login'}</span>
      <span class="username">{login.username}</span>
    </span>
  );
}

interface LoginsProps {
  page: Page;
  logins: Login[];
  busy: boolean;
  fill: (login: Login) => void;
  copy: (login: LoginRef, field: Field) => void;
  /** Creates a new password, if the form takes one. */
  renew: ((login: Login) => void) | null;
}

/** The logins that match. Enter fills the first one, and the arrow keys move between them. */
function Logins({ page, logins, busy, fill: fillWith, copy, renew }: LoginsProps) {
  const [open, setOpen] = useState<{ n: number; what: 'copy' | 'renew' }>();
  const list = useRef<HTMLUListElement>(null);
  const all = (): HTMLButtonElement[] => [
    ...(list.current?.querySelectorAll<HTMLButtonElement>('button.login') ?? []),
  ];
  // Before the list is seen: Enter may follow at once.
  useLayoutEffect(() => all()[0]?.focus(), []);
  const move = (e: KeyboardEvent): void => {
    const by = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (by === undefined) return;
    e.preventDefault();
    const buttons = all();
    const at = buttons.findIndex((b) => b === document.activeElement);
    buttons[Math.min(Math.max(at + by, 0), buttons.length - 1)]?.focus();
  };
  return (
    <ul class="logins" ref={list} onKeyDown={move}>
      {logins.map((login, n) => {
        const fields = copies(login);
        const nothing = wanted(page, login).length === 0;
        const lacks = nothing ? missing(page, login) : null;
        const shown = open?.n === n ? open.what : null;
        const show = (what: 'copy' | 'renew', name: string) => (
          <button
            type="button"
            class="link"
            aria-expanded={shown === what}
            onClick={() => setOpen(shown === what ? undefined : { n, what })}
          >
            {name}
          </button>
        );
        return (
          <li>
            <div class="line">
              <button
                type="button"
                class="login"
                disabled={nothing}
                aria-busy={busy}
                onClick={() => fillWith(login)}
              >
                <Names login={login} />
              </button>
              {renew && login.mayChange && show('renew', 'New password')}
              {fields.length > 0 && show('copy', 'Copy')}
            </div>
            {lacks !== null && <p class="muted">{MISSING[lacks]}</p>}
            {shown === 'renew' && renew && (
              <div class="offer">
                <p>
                  Arg creates a new password for this login, saves it, and puts it into the form. The
                  old one stays in the login’s history.
                </p>
                <button type="button" disabled={busy} onClick={() => renew(login)}>
                  Create and fill
                </button>
              </div>
            )}
            {shown === 'copy' && (
              <div class="copies">
                {fields.map(([field, name]) => (
                  <button type="button" onClick={() => copy(login.login, field)}>
                    {name}
                  </button>
                ))}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function copies(login: Login): [Field, string][] {
  if (!login.mayCopy) return [];
  const all: [Field, string][] = [];
  if (login.username !== '') all.push([Field.username, 'User name']);
  if (login.hasPassword) all.push([Field.password, 'Password']);
  if (login.hasCode) all.push([Field.code, 'One-time code']);
  return all;
}

const root = document.getElementById('app');
if (root) render(<App />, root);
