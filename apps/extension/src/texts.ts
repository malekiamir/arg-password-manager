// What the extension says when something does not work.

import type { Why } from './channel';
import type { State } from './page';
import type { Cannot } from './tab';
import { Field, type Problem } from './wire';

export const WHY: Record<Why, string> = {
  not_running: 'Arg is not running. Start it and unlock it, then try again.',
  locked: 'Arg is locked.',
  not_paired: 'Arg no longer knows this browser. Connect it again.',
  no_code: 'That code is no longer valid. Make a new one in Arg.',
  not_allowed: 'Arg does not accept this browser. Connect it again from this browser.',
  busy: 'Arg is busy with other connections. Try again in a moment.',
  failed: 'Arg did not accept the connection. Try again.',
  update_arg: 'Arg is older than this extension. Update Arg.',
  update_extension: 'This extension is older than Arg. Update the extension.',
  unreachable:
    'This browser cannot reach Arg. Check that Arg is installed, and that this browser is ' +
    'switched on in Arg under Settings, Browsers. Arg does not work with browsers installed as ' +
    'Snap or Flatpak.',
  closed: 'Arg ended the connection. It may have locked.',
  timeout: 'Arg gave no answer.',
  broken: 'Something is wrong with the connection to Arg. Nothing was filled. Try again.',
};

export const PROBLEM: Record<Problem, string> = {
  bad_address: 'Arg does not fill on this address.',
  no_match: 'This login does not belong to this page any more.',
  not_permitted: 'You are not allowed to do this with this login.',
  limit:
    'This browser has asked for many logins, so Arg wants to check with you first. ' +
    'Answer the question in Arg.',
  declined: 'You did not allow this browser in Arg.',
  not_available: 'Arg has no such value for this login.',
  not_saved: 'Arg could not save the change. Nothing was changed.',
};

export const CANNOT: Record<Cannot, string> = {
  no_web_page: 'Arg fills only on web pages.',
  no_popup: 'This works only from Arg’s button in the toolbar.',
  not_secure: 'This page is not secure (http). Arg fills only on https pages.',
  closed:
    'The browser does not let extensions into this page. If it was still loading, close this and ' +
    'press the button again.',
  moving: 'The page was still loading. Try again.',
};

/** Why Arg fills nothing, although a login matches. */
export const FORM: Record<Exclude<State, 'login'>, string> = {
  none: 'Arg found no login form here. You can copy instead.',
  several: 'This page has more than one login form. Click into the one you want, then try again.',
  covered: 'Something covers the login form. Close it, then try again.',
  new: 'This form is for a new password. Arg does not put your current one there.',
  unsure: 'Arg cannot tell which field is for your current password. You can copy it instead.',
};

export const MADE = {
  filled: 'Saved in Arg and filled in. Now send the form.',
  changed: 'The form has changed. Nothing was saved. Open this window again.',
  saved: 'Arg has saved the new password, but could not put it into the form. Copy it instead.',
  not_available: 'This form allows fewer than 8 characters. Arg creates no password that short.',
  history: 'If the site does not take it, you find the old password in this login’s history in Arg.',
} as const;

export const MISSING: Record<Field, string> = {
  [Field.username]: 'This login has no user name in Arg.',
  [Field.password]: 'This login has no password in Arg.',
  [Field.code]: 'This login has no one-time code in Arg.',
};
