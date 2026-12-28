// What follows a press, for the popup and for the shortcut that fills at once
// (docs/m3/DESIGN.md sections 4.3 and 4.5).

import type { Session } from './channel';
import type { Typed, Values } from './page';
import { type Page, still, write } from './tab';
import { type Address, Field, type Login, type LoginRef, type Problem } from './wire';

export function addressOf(page: Page): Address {
  return { page: page.origin, frame: page.frame };
}

/** The fields of `login` that the page's form asks for. */
export function wanted(page: Page, login: Login): Field[] {
  const fields: Field[] = [];
  // The app gives no empty value (08 section 2.7, `not_available`).
  if (page.form.username && login.username !== '') fields.push(Field.username);
  if (page.form.password && login.hasPassword) fields.push(Field.password);
  if (page.form.code && login.hasCode) fields.push(Field.code);
  return fields;
}

/** What the form cannot do without, and the login does not have. */
export function missing(page: Page, login: Login): Field | null {
  const { username, password, code } = page.form;
  if (password) return login.hasPassword ? null : Field.password;
  if (code) return login.hasCode ? null : Field.code;
  return username && login.username === '' ? Field.username : null;
}

export type Filled =
  | 'filled'
  /** The form asks for something that the login does not have. */
  | { missing: Field }
  /** The page or its form changed meanwhile, and at least one field was not written. */
  | 'changed'
  | { problem: Problem };

export type Made =
  | 'filled'
  /** Arg has the new password, and the page does not. */
  | { saved: LoginRef }
  /** The form has gone. Nothing was done. */
  | 'changed'
  | { problem: Problem };

/**
 * Creates a password and saves it with a new login. Only then does it go into the page's form, so
 * that no password is ever lost (08 section 3.9, E-9).
 */
export async function create(
  session: Session,
  page: Page,
  typed: Typed,
  username: string,
): Promise<Made> {
  if (!(await still(page))) return 'changed';
  const { maxLength } = page.form;
  const address = addressOf(page);
  const answer = await session.ask({ type: 'create', address, title: '', username, maxLength });
  if ('problem' in answer) return answer;
  const { login, password: fresh } = answer.done;
  return writeNew(page, typed, username, { fresh }, login);
}

/**
 * Creates a new password for a login that Arg has, and puts it into the page's form. The current
 * one goes there too if the form asks for it and the user has not typed it.
 */
export async function renew(
  session: Session,
  page: Page,
  typed: Typed,
  { login, username, hasPassword }: Login,
): Promise<Made> {
  if (!(await still(page))) return 'changed';
  const address = addressOf(page);
  const values: Values = {};
  if (page.form.password && typed.password === '' && hasPassword) {
    // Before the new one takes its place.
    const answer = await session.ask({ type: 'fill', address, login, fields: [Field.password] });
    if ('problem' in answer) return answer;
    values.password = answer.done.get(Field.password) ?? '';
  }
  const { maxLength } = page.form;
  const answer = await session.ask({ type: 'renew', address, login, maxLength });
  if ('problem' in answer) return answer;
  return writeNew(page, typed, username, { ...values, fresh: answer.done }, login);
}

async function writeNew(
  page: Page,
  typed: Typed,
  username: string,
  values: Values,
  saved: LoginRef,
): Promise<Made> {
  // What the user typed as the user name stays. A form may have no field for it.
  if (typed.username === '' && username !== '') values.username = username;
  const written = await write(page, values);
  const whole = written?.fresh && (values.password === undefined || written.password);
  return whole ? 'filled' : { saved };
}

/** Gets one login's values and writes them into the page (08 section 3.9, E-1, E-4 and E-5). */
export async function fill(session: Session, page: Page, login: Login): Promise<Filled> {
  const fields = wanted(page, login);
  const lacks = missing(page, login);
  if (fields.length === 0) return lacks === null ? 'changed' : { missing: lacks };
  const answer = await session.ask({
    type: 'fill',
    address: addressOf(page),
    login: login.login,
    fields,
  });
  if ('problem' in answer) return answer;
  const values: Values = {};
  const username = answer.done.get(Field.username);
  const password = answer.done.get(Field.password);
  const code = answer.done.get(Field.code);
  if (username !== undefined) values.username = username;
  if (password !== undefined) values.password = password;
  if (code !== undefined) values.code = code;
  answer.done.clear();
  const written = await write(page, values);
  if (!written) return 'changed';
  const names = {
    [Field.username]: 'username',
    [Field.password]: 'password',
    [Field.code]: 'code',
  } as const;
  if (!fields.every((f) => written[names[f]])) return 'changed';
  return lacks === null ? 'filled' : { missing: lacks };
}
