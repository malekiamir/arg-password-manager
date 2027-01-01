# Arg on 30 real websites (M3 WP12)

Run on 2027-01-01 with Chrome 159.0.8154.113 on a Mac, by `scripts/top-sites.sh`. This is the exit
criterion of `DESIGN.md` section 9.3: at least 27 of 30 sites filled correctly, and never a password
in a wrong field.

**Result: 27 of 30 are filled correctly, so the criterion is met, with nothing to spare.** No
password was in a wrong field on any site. The other three, PayPal, eBay and Reddit, ask whether the
visitor is a robot before they show a login form. Nobody has tried Arg on them yet.

**What this does not show:** on 17 of the 27 sites only the user name was filled, because the
password comes on a second page, and that page needs an account. So on real sites the password was
filled on 10. For second pages there are only the form samples in
`apps/extension/test/browser/samples.mjs`, which are written from experience.

## How it was done

- Arg held a made-up login for the address that the browser was on in the end. The test opened the
  login page, answered a question about cookies with no where that was offered, and pressed Arg's
  button and then Enter, as a person would.
- Then it read every field of the page, also hidden ones and those in frames and shadow trees, and
  noted which of them held the user name or the password. I also looked at a picture of each page.
- No form was sent and no account was used. The user name was `arg.test@example.org`, which can
  belong to nobody, with a random password for each site. Intesa Sanpaolo takes only digits, so it got
  some.
- 22 sites were done without a visible window. Five turn such a browser away, and got one with a
  window. The browser always said truthfully what it is.
- Afterwards the browser's folder and Arg's were searched for the passwords. None was there. Intesa
  Sanpaolo's PIN was left out: any five digits can be in a file by chance.

## Every site

| Site | Login page | Result | Notes |
|---|---|---|---|
| Google | accounts.google.com | User name | Password on the next page |
| Microsoft | login.live.com | User name | Password on the next page |
| Apple | account.apple.com | User name | The form is in a frame from idmsa.apple.com. Arg asked first, and filled after "Look there". The password field is not shown yet, and Arg left it empty |
| Amazon | www.amazon.it | User name | Password on the next page |
| Facebook | www.facebook.com | User name and password | |
| Instagram | www.instagram.com | User name and password | |
| X | x.com | User name | With a window. Password on the next page |
| LinkedIn | www.linkedin.com | User name and password | The page has a second, hidden form and copies into it what is typed. It does so without Arg too |
| GitHub | github.com | User name and password | |
| Netflix | www.netflix.com | User name | The password field is not shown yet, and Arg left it empty |
| Spotify | accounts.spotify.com | User name | Password on the next page |
| Disney+ | www.disneyplus.com | User name | Password on the next page |
| PayPal | www.paypal.com | **Not tried** | "Confirm you're human", also with a window |
| eBay | www.ebay.com | **Not tried** | "Please verify yourself to continue", also with a window |
| Booking.com | account.booking.com | User name | The password field is not shown yet, and Arg left it empty |
| Airbnb | www.airbnb.com | User name | Password on the next page |
| Dropbox | www.dropbox.com | User name | Password on the next page |
| Adobe | auth.services.adobe.com | User name | With a window. Password on the next page |
| Reddit | www.reddit.com | **Not tried** | "Prove your humanity", also with a window |
| Wikipedia | auth.wikimedia.org | User name and password | |
| Steam | store.steampowered.com | User name and password | The search field stayed empty |
| Discord | discord.com | User name and password | |
| OpenAI | chatgpt.com | User name | With a window. Password on the next page |
| Zoom | zoom.us | User name | Password on the next page |
| WordPress.com | wordpress.com | User name | With a window. Password on the next page |
| IKEA | it.accounts.ikea.com | User name | The page sends a code by email. The password is behind a link, "Accedi con la password" |
| Zalando | accounts.zalando.com | User name | With a window. Password on the next page |
| Poste Italiane | securelogin.poste.it | User name and password | |
| Intesa Sanpaolo | www.intesasanpaolo.com | User name and password | User code and PIN, in a frame of the same site |
| Trenitalia | www.lefrecce.it | User name and password | The fields for the journey stayed empty |

"Password on the next page" is what these sites usually do. The test did not go there.

## What to know

- **Arg's code did not change for this run.** Arg missed a form once, at Intesa Sanpaolo: the button
  was pressed while the bank's page was still loading its form. Pressed again when the form is there,
  Arg fills it.
- **A field that is too short cuts a login.** Intesa Sanpaolo's fields take 8 and 5 characters. With a
  longer login the page dropped the rest, as it does when somebody types, and Arg did not say so.
- **Only Chrome was tried.** Firefox runs the same page script and passes the same form samples, but
  it has not been on these sites.
- **Sites change.** This is one day's result, from one country, with the pages that these sites show
  to a visitor who has never been there.
- **Still to do by hand:** PayPal, eBay and Reddit, by somebody who answers the question about robots.
