// The shapes of real forms (docs/m3/DESIGN.md section 9.1): [what, address, body, result, made].
// The result is which fields hold the login afterwards, by name or id, or why Arg found no form.
// `made`, of forms that take a new password: what they hold after Arg has created one.
//
// The first steps of the named sites are hand-written copies of what their public sign-in pages
// had on 2026-12-26: the attributes and the order of the fields, and the decoys around them. What
// follows a first step cannot be seen without an account, so those are written from experience.

const PASS = { type: 'password' };
const attributes = (a) =>
  Object.entries(a)
    .map(([k, v]) => ` ${k}="${v}"`)
    .join('');
const input = (a, label = '') =>
  label ? `<p><label>${label} <input${attributes(a)}></label></p>` : `<input${attributes(a)}>`;
const form = (inside, a = {}, button = 'Sign in') =>
  `<form${attributes(a)}>${inside}<button>${button}</button></form>`;
const gone = (inside) => `<div style="display: none">${inside}</div>`;
const digits = (n, a = {}) =>
  Array.from({ length: n }, (_, i) => input({ name: `d${i}`, maxlength: 1, ...a })).join('');
const D = ['d0', 'd1', 'd2', 'd3', 'd4', 'd5'];
const both = (username, password) => ({ [username]: 'ann', [password]: 'pw' });
const each = Object.fromEntries(D.map((d, i) => [d, `${i + 1}`]));

/** A component of its own around a field, as in Reddit's forms. */
const element = (name, inside) =>
  `<${name}><template shadowrootmode="open">${inside}</template></${name}>`;

export const samples = [
  // ---- User name and password together ----
  [
    'GitHub: with a trap for robots',
    'github.test/login',
    form(
      input({ type: 'text', name: 'login', autocomplete: 'username' }, 'Username or email address') +
        input({ ...PASS, name: 'password', autocomplete: 'current-password' }, 'Password') +
        gone(input({ type: 'text', name: 'required_field_29ca' })),
      { action: '/session' },
    ),
    both('login', 'password'),
  ],
  [
    'Wikipedia: a search field first',
    'auth.wiki.test/Special:UserLogin',
    form(input({ type: 'search', name: 'search', placeholder: 'Search' }), { id: 'searchform' }) +
      form(
        input({ name: 'wpName', autocomplete: 'username webauthn' }, 'Username') +
          input({ ...PASS, name: 'wpPassword', autocomplete: 'current-password' }, 'Password'),
        { name: 'userlogin' },
      ),
    both('wpName', 'wpPassword'),
  ],
  [
    'LinkedIn: no form, and everything twice',
    'linked.test/login',
    gone(
      input({ type: 'email', id: 'r1', autocomplete: 'username' }) +
        input({ ...PASS, id: 'r2', autocomplete: 'current-password' }),
    ) +
      input({ type: 'email', id: 'r3', autocomplete: 'username' }, 'Email o telefono') +
      input({ ...PASS, id: 'r4', autocomplete: 'current-password' }, 'Password') +
      '<button>Accedi</button>',
    both('r3', 'r4'),
  ],
  [
    'Steam: nothing but labels',
    'steam.test/login/',
    form(input({ type: 'text', name: 'term', role: 'combobox', placeholder: 'Search the store' })) +
      form(
        input({ type: 'text', id: 'r5' }, 'Sign in with account name') +
          input({ ...PASS, id: 'r6' }, 'Password'),
      ),
    both('r5', 'r6'),
  ],
  [
    'Trenitalia: in the same form as the search for trains',
    'trains.test/it.html',
    form(
      input({ name: 'j_username', placeholder: 'Inserisci user / codice' }, 'User / Codice') +
        input({ name: 'fix' }) +
        input({ ...PASS, name: 'j_password', autocomplete: 'off' }, 'Password') +
        input({ name: 'partenza', role: 'combobox' }, 'Partenza da') +
        input({ name: 'arrivo', role: 'combobox' }, 'Arrivo a'),
      { id: 'searchForm', action: '/auth/handleLogin' },
      'Cerca',
    ),
    both('j_username', 'j_password'),
  ],
  [
    'a sign-up form beside it',
    'social.test/',
    form(
      input({ name: 'reg_email' }, 'Email') + input({ ...PASS, name: 'reg_pass' }, 'New password'),
      { id: 'reg' },
      'Sign up',
    ) + form(input({ name: 'email' }) + input({ ...PASS, name: 'pass' }), { id: 'login' }, 'Log in'),
    both('email', 'pass'),
  ],
  [
    'with a field for a one-time code',
    'vpn.test/',
    form(
      input({ name: 'user' }, 'User') + input({ ...PASS, name: 'pass' }, 'Password') +
        input({ name: 'otp' }, 'Authenticator code'),
    ),
    { ...both('user', 'pass'), otp: '123456' },
  ],

  // ---- First step: the user name alone ----
  [
    'Google: a hidden password field',
    'accounts.goog.test/v3/signin/identifier',
    form(
      input({ name: 'identifier', id: 'identifierId', autocomplete: 'username' }, 'Email or phone') +
        gone(input({ ...PASS, name: 'hiddenPassword', 'aria-hidden': 'true' })),
      {},
      'Next',
    ),
    { identifier: 'ann' },
  ],
  [
    'Amazon: no autocomplete for the name',
    'amazon.test/ap/signin',
    form(
      input({ name: 'email', autocomplete: 'webauthn' }, 'Enter mobile number or email') +
        gone(input({ ...PASS, name: 'password' })),
      { name: 'signIn', action: '/ax/claim?openid.return_to=https://amazon.test/search' },
      'Continue',
    ),
    { email: 'ann' },
  ],
  [
    'Booking.com: a decoy that is drawn',
    'account.booking.test/sign-in',
    form(
      input({ ...PASS, name: 'password', autocomplete: 'current-password', 'aria-hidden': 'true' }) +
        input({ type: 'email', name: 'username', autocomplete: 'username' }, 'Email address'),
      {},
      'Continue with email',
    ),
    { username: 'ann' },
  ],
  [
    'Netflix: a password field folded away',
    'netflix.test/login',
    form(
      `${input({ name: 'userLoginId', autocomplete: 'email' }, 'Email or mobile number')}
       <div style="height: 0; overflow: hidden">
       ${input({ ...PASS, name: 'password', autocomplete: 'password' }, 'Password')}</div>`,
      {},
      'Continue',
    ),
    { userLoginId: 'ann' },
  ],
  [
    'Zoom: autocomplete switched off',
    'zoom.test/signin',
    form(
      input({ name: 'account', autocomplete: 'off', 'aria-label': 'Enter email or phone number' }) +
        gone(input({ ...PASS, name: 'password', autocomplete: 'off' })),
      {},
      'Next',
    ),
    { account: 'ann' },
  ],
  [
    'Airbnb: said to be a telephone number, and only its label is drawn',
    'airbnb.test/login',
    form(
      `<label style="display: block; position: relative; width: 300px; height: 40px">
       <div>Phone number or email</div><div style="position: absolute; inset: 0; opacity: 0">
       <input id="phone-or-email" autocomplete="tel-national"></div></label>`,
      {},
      'Continue',
    ),
    { 'phone-or-email': 'ann' },
  ],
  [
    'the same for a password, which stays hidden',
    'airbnb.test/login/password',
    form(
      `<label style="display: block; position: relative; width: 300px; height: 40px">
       <div>Password</div><div style="position: absolute; inset: 0; opacity: 0">
       <input id="secret" type="password"></div></label>`,
    ),
    'none',
  ],
  [
    'a transparent field whose label is somewhere else',
    'airbnb.test/login/apart',
    form(
      `<label for="mail">Email</label><div style="height: 60px"></div>
       <input id="mail" autocomplete="username" style="opacity: 0">`,
    ),
    'none',
  ],
  [
    'Disney+: only the address says what it is',
    'disney.test/identity/login/enter-email',
    form(input({ type: 'email', name: 'email' }, 'Email'), {}, 'Continue'),
    { email: 'ann' },
  ],
  [
    'the same behind a question about cookies',
    'disney.test/identity/login/cookies',
    `${form(input({ type: 'email', name: 'email' }, 'Email'), {}, 'Continue')}
     <div style="position: fixed; inset: 0; background: #fff">We use cookies. <button>OK</button></div>`,
    'covered',
  ],
  [
    'a question about cookies over the password alone',
    'disney.test/login/cookies',
    form(
      input({ name: 'email', autocomplete: 'username' }, 'Email') +
        `<div style="position: relative">${input({ ...PASS, name: 'pass' }, 'Password')}
         <div style="position: absolute; inset: 0; background: #fff">We use cookies.</div></div>`,
    ),
    'covered',
  ],
  [
    'and over a new password, beside the current one',
    'disney.test/password',
    form(
      input({ ...PASS, name: 'pass' }, 'Password') +
        `<div style="position: relative">${input({ ...PASS, name: 'again' }, 'Confirm password')}
         <div style="position: absolute; inset: 0; background: #fff">We use cookies.</div></div>`,
    ),
    'covered',
  ],
  [
    'a covered login form beside a free one',
    'disney.test/two',
    `<div style="position: relative">${form(input({ name: 'u1' }) + input({ ...PASS, name: 'p1' }))}
     <div style="position: absolute; inset: 0; background: #fff">Closed</div></div>
     ${form(input({ name: 'u2' }) + input({ ...PASS, name: 'p2' }))}`,
    both('u2', 'p2'),
  ],
  [
    'in a part of the page that scrolls by itself',
    'app.test/login',
    // Here it is the form, whose fields may hide what a script would ask it for.
    form(
      `<div style="height: 1500px"></div>${input({ name: 'user' })}${input({ ...PASS, name: 'pass' })}
       ${gone(input({ name: 'getBoundingClientRect' }) + input({ name: 'scrollTop' }))}`,
      { style: 'height: 200px; overflow: auto' },
    ),
    both('user', 'pass'),
  ],
  [
    'to the left of such a part, where nobody can scroll',
    'app.test/login/left',
    `<div style="height: 200px; overflow: auto; position: relative"><div style="position: absolute;
     left: -900px">${form(input({ name: 'user' }) + input({ ...PASS, name: 'pass' }))}</div></div>`,
    'none',
  ],
  [
    'IKEA, with a newsletter form below',
    'accounts.ikea.test/login',
    form(
      input({ type: 'email', id: 'login-form-username', autocomplete: 'username' }, 'indirizzo e-mail'),
      { name: 'passwordless-primary-login-form' },
      'Continua',
    ) + form(input({ type: 'email', name: 'news' }, 'Email'), { id: 'newsletter' }, 'Iscriviti'),
    { 'login-form-username': 'ann' },
  ],

  [
    'only the host says what it is',
    'account.adobe.test/',
    form(input({ type: 'email', name: 'email' }, 'Email address'), {}, 'Continue'),
    { email: 'ann' },
  ],

  // ---- Second step: the password alone ----
  [
    'the chosen name is only shown',
    'accounts.goog.test/v3/signin/challenge/pwd',
    `<p>ann@example.org</p>${form(
      gone(input({ type: 'email', name: 'identifier', autocomplete: 'username' })) +
        input({ ...PASS, name: 'Passwd', autocomplete: 'current-password' }, 'Enter your password'),
      {},
      'Next',
    )}`,
    { Passwd: 'pw' },
  ],
  [
    'the chosen name cannot be changed',
    'microsoft.test/ppsecure/post.srf',
    form(
      `<input name="loginfmt" type="email" readonly value="ann@example.org">
       ${input({ ...PASS, name: 'passwd', placeholder: 'Password' })}`,
    ),
    { loginfmt: 'ann@example.org', passwd: 'pw' },
  ],
  [
    'asked again before a change',
    'github.test/sessions/sudo',
    form(input({ ...PASS, name: 'sudo_password' }, 'Confirm your password'), {}, 'Confirm'),
    { sudo_password: 'pw' },
  ],

  // ---- One-time codes ----
  [
    'GitHub: a code',
    'github.test/sessions/two-factor/app',
    form(input({ name: 'app_otp', autocomplete: 'one-time-code' }, 'Authentication code'), {}, 'Verify'),
    { app_otp: '123456' },
  ],
  [
    'Google: a code, by its name',
    'accounts.goog.test/signin/challenge/totp',
    form(
      input({ type: 'tel', name: 'totpPin' }, 'Enter code') +
        '<label><input type="checkbox" name="trust"> Trust this device</label>',
      {},
      'Next',
    ),
    { totpPin: '123456' },
  ],
  [
    'Amazon: a code, by its name',
    'amazon.test/ap/mfa',
    form(input({ type: 'tel', id: 'auth-mfa-otpcode', name: 'otpCode' }, 'Enter OTP')),
    { otpCode: '123456' },
  ],
  [
    'a code in Italian',
    'servizi.test/accesso/verifica',
    form(input({ name: 'c1' }, 'Codice di verifica'), {}, 'Conferma'),
    { c1: '123456' },
  ],
  [
    'a code that is hidden as it is typed',
    'work.test/login',
    form(input({ ...PASS, name: 'passcode', autocomplete: 'one-time-code' }, 'Passcode')),
    { passcode: '123456' },
  ],
  ['a field for each digit', 'chat.test/verify', form(digits(6, { inputmode: 'numeric' })), each],
  [
    'a field for each digit, hidden, with a script that moves on',
    'chat.test/2fa',
    `${form(digits(6, { ...PASS, 'aria-label': 'Verification code digit' }))}
     <script>for (const f of document.querySelectorAll('input'))
       f.addEventListener('input', () => f.nextElementSibling?.focus());</script>`,
    each,
  ],
  [
    'the first field takes a whole code when it is pasted',
    'chat.test/mfa',
    form(
      input({ name: 'd0', autocomplete: 'one-time-code', inputmode: 'numeric' }) +
        digits(6, { type: 'tel' }).slice(digits(1, { type: 'tel' }).length),
    ),
    each,
  ],
  ['more digits than the code has', 'chat.test/8', form(digits(8, { inputmode: 'numeric' })), {}],

  // ---- Changing a password ----
  [
    'old and new, by their names',
    'forum.test/settings',
    form(
      input({ ...PASS, name: 'old_password' }) +
        input({ ...PASS, name: 'newPassword' }) +
        input({ ...PASS, name: 'newPasswordConfirm' }),
      {},
      'Save',
    ),
    { old_password: 'pw' },
    { old_password: 'pw', newPassword: 'made', newPasswordConfirm: 'made' },
  ],
  [
    'old and new, by labels in Italian, the new one first',
    'conto.test/profilo',
    form(
      input({ ...PASS, id: 'p1' }, 'Nuova password') +
        input({ ...PASS, id: 'p2' }, 'Conferma password') +
        input({ ...PASS, id: 'p3' }, 'Password attuale'),
      {},
      'Salva',
    ),
    { p3: 'pw' },
    { p1: 'made', p2: 'made', p3: 'pw' },
  ],
  [
    'the old one is just called password',
    'forum.test/account',
    form(
      input({ ...PASS, name: 'password' }) +
        input({ ...PASS, name: 'fresh', autocomplete: 'new-password' }) +
        input({ ...PASS, name: 'repeat', autocomplete: 'new-password' }),
    ),
    { password: 'pw' },
    { password: 'pw', fresh: 'made', repeat: 'made' },
  ],
  [
    'three fields that say nothing',
    'old.test/pw.cgi',
    form(input({ ...PASS, name: 'a' }) + input({ ...PASS, name: 'b' }) + input({ ...PASS, name: 'c' })),
    'unsure',
  ],
  [
    'a PIN beside the password: Arg creates nothing for it',
    'bank2.test/login/pin',
    form(
      input({ ...PASS, name: 'password', autocomplete: 'current-password' }, 'Password') +
        input({ ...PASS, name: 'pin' }, 'PIN'),
    ),
    { password: 'pw' },
  ],

  // ---- Signing up ----
  [
    'Wikipedia: a new account',
    'auth.wiki.test/Special:CreateAccount',
    form(
      input({ name: 'wpName', autocomplete: 'username' }, 'Username') +
        input({ ...PASS, name: 'wpPassword', autocomplete: 'new-password' }, 'Password') +
        input({ ...PASS, name: 'retype', autocomplete: 'new-password' }, 'Confirm password') +
        input({ type: 'email', name: 'email', autocomplete: 'email' }, 'Email address (optional)'),
      { id: 'userlogin2', name: 'userlogin2' },
      'Create your account',
    ),
    'new',
    { wpName: 'ann', wpPassword: 'made', retype: 'made' },
  ],
  [
    'Facebook: a new account, without a form',
    'social.test/r.php',
    input({ id: 'f1', autocomplete: 'given-name' }, 'First name') +
      input({ id: 'f2', autocomplete: 'email', 'aria-label': 'Mobile number or email' }) +
      input({ ...PASS, id: 'f3', autocomplete: 'new-password' }, 'Password'),
    'new',
    { f2: 'ann', f3: 'made' },
  ],
  [
    'only the button says that the account is new',
    'shop.test/start',
    form(input({ name: 'email' }) + input({ ...PASS, name: 'password' }), {}, 'Create account'),
    'new',
    { email: 'ann', password: 'made' },
  ],
  [
    'only the address says that the account is new',
    'shop.test/register',
    form(input({ name: 'email' }) + input({ ...PASS, name: 'password' }), {}, 'Continue'),
    'new',
    { email: 'ann', password: 'made' },
  ],
  [
    'two fields, the second to repeat the first',
    'shop.test/join-us',
    form(
      input({ name: 'email' }) + input({ ...PASS, name: 'pw1' }, 'Password') +
        input({ ...PASS, name: 'pw2' }, 'Confirm password'),
      {},
      'Go',
    ),
    'new',
    { email: 'ann', pw1: 'made', pw2: 'made' },
  ],
  [
    'a new password after a link in an e-mail',
    'forum.test/reset',
    form(
      input({ ...PASS, name: 'one' }, 'Neues Passwort') +
        input({ ...PASS, name: 'two' }, 'Passwort wiederholen'),
      {},
      'Speichern',
    ),
    'new',
    { one: 'made', two: 'made' },
  ],
  [
    'three new passwords, and no telling what the third one is for',
    'forum.test/reset/more',
    form(
      ['one', 'two', 'three'].map((name) => input({ ...PASS, name, autocomplete: 'new-password' })).join(''),
    ),
    'new',
    {},
  ],
  [
    'the first step of a new account',
    'github.test/signup',
    form(input({ type: 'email', name: 'email', autocomplete: 'username' }, 'Email'), {}, 'Continue'),
    'none',
  ],

  // ---- Not a login ----
  [
    'a newsletter',
    'login.news.test/',
    form(input({ type: 'email', name: 'email' }, 'Your email'), { id: 'newsletter' }, 'Subscribe'),
    'none',
  ],
  [
    'an address without anything about a login',
    'news.test/contact',
    form(input({ type: 'email', name: 'email' }, 'Your email'), {}, 'Send'),
    'none',
  ],
  ['a search for people', 'social.test/session', input({ name: 'q', placeholder: 'Search users' }), 'none'],
  [
    'codes of other kinds',
    'shop.test/checkout',
    form(
      input({ name: 'postal_code' }, 'ZIP code') + input({ name: 'coupon' }, 'Voucher code') +
        input({ name: 'cvc', maxlength: 4 }, 'Card security code'),
      {},
      'Pay',
    ),
    'none',
  ],
  ['some digits of a PIN', 'bank2.test/pin', form(digits(3, { inputmode: 'numeric' })), 'none'],

  // ---- Shadow trees ----
  [
    'every field in an element of its own',
    'reddit.test/login',
    `<x-login><template shadowrootmode="open">${form(
      element('x-text', input({ name: 'username', autocomplete: 'username' }, 'Email or username')) +
        element('x-text', input({ ...PASS, name: 'password' }, 'Password')),
    )}</template></x-login>`,
    both('username', 'password'),
  ],
  [
    'a form whose elements hold the fields, and slots for the labels',
    'components.test/login',
    form(
      `<x-field><template shadowrootmode="open"><slot></slot>${input({ name: 'mail' })}</template>Email</x-field>
       <x-field><template shadowrootmode="open"><div><slot></slot></div></template>
         ${input({ ...PASS, name: 'secret' })}</x-field>`,
    ),
    both('mail', 'secret'),
  ],
  [
    'a field that its element hides',
    'components.test/hidden',
    form(
      `${input({ name: 'mail' })}<x-field><template shadowrootmode="open">
       <div style="opacity: .1"><slot></slot></div></template>${input({ ...PASS, name: 'secret' })}</x-field>`,
      { action: '/save' },
      'Save',
    ),
    'none',
  ],
];
