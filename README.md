# HeaderScope

Grades the security headers and cookies of a website and shows how to fix each
problem. Written in JavaScript with no dependencies.

## Checks

- HTTPS and `Strict-Transport-Security`
- `Content-Security-Policy`, including `unsafe-inline`, broad sources and missing `base-uri`
- Clickjacking protection
- `X-Content-Type-Options` and `Referrer-Policy`
- Open CORS and version numbers in `Server` or `X-Powered-By`
- `Secure`, `HttpOnly` and `SameSite` on every cookie

## Usage

Requires Node.js 20 or later.

```sh
node bin/headerscope.js example.com
node bin/headerscope.js https://example.com --json
node bin/headerscope.js staging.example.com --min-grade B
```

Example output (shortened):

```
https://example.com/ (HTTP 200)
Grade F  Score 30/100

[FAIL] Strict-Transport-Security is missing
       Fix: Strict-Transport-Security: max-age=31536000; includeSubDomains
[FAIL] X-Content-Type-Options is not nosniff
       Fix: X-Content-Type-Options: nosniff
```

Exit codes: `0` ok, `1` below `--min-grade`, `2` error.

## Use as a library

```js
import { audit } from './src/audit.js';

const { grade, findings } = audit(response.headers, new URL(response.url));
```

## Limitations

- Audits one page: the final response after redirects
- The score is this project's own scale, not an industry standard
- Policies set in an HTML `<meta>` tag are not read
- A good grade means good headers, not a secure application

## Tests

```sh
npm test
```

## License

MIT
