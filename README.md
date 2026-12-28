# jwt

JSON Web Tokens for [BinX](https://binx-lang.org): make them when people sign in, and check them at each request. Signed messages (JWS) and encrypted ones (JWE) too.

```sh
binx add github.com/binx-packages/jwt
```

It needs no permission: it reaches no network, no files and no environment variables, and `binx check --permissions` shows it. It holds your secret keys, so that matters.

**For the tokens of Google, Auth0, Keycloak, Cognito and other sign-in services**, use [jwks](https://github.com/binx-packages/jwks). It fetches their keys, and checks the tokens with this package.

```binx
type Session {
  user: Int
  city: String = "Montreal"
}

let key = jwt.hs256(env.get("JWT_SECRET") ?? "")

// At sign-in: good for an hour.
let token = jwt.sign(Session(user: 42), key)

// At each request:
let session: Session = jwt.read(token, key)
```

Protect routes in three lines:

```binx
let auth = jwt.guard(key).issuer("https://shop.example").audience("shop")
let orders = http.routes().get("/orders", list_orders).before(fn(req) => auth.required(req.header("Authorization")))
http.routes().group("", orders).serve(8080)
```

## Contents

- [What it does for you](#what-it-does-for-you)
- [Making a token](#making-a-token)
- [Checking a token](#checking-a-token)
- [Web requests](#web-requests)
- [When a token is refused](#when-a-token-is-refused)
- [Keys](#keys)
- [Keys that change](#keys-that-change)
- [Keys from somewhere else](#keys-from-somewhere-else)
- [Encrypted tokens](#encrypted-tokens)
- [Other signed messages (JWS)](#other-signed-messages-jws)
- [Other encrypted messages (JWE)](#other-encrypted-messages-jwe)
- [Compared with Go and Rust](#compared-with-go-and-rust)
- [Speed](#speed)
- [Limits](#limits)
- [Tests](#tests)
- [License](#license)

## What it does for you

Most break-ins through JWT came from a few known mistakes ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) lists them). Here they need no care from you:

- **You say the algorithm, not the token.** A key has exactly one algorithm. A token whose header names another one is refused.
- **There is no `none`.** A token without a signature can't be made, and can't be read.
- **A public key is never a secret.** `jwt.hs256(public_key_text)` is refused, whether it's PEM, a certificate, a JWK, SSH or DER.
- **Short secrets are refused.** HS256 needs 32 bytes, HS384 48, HS512 64. RSA needs 2048 bits.
- **A token must expire**, unless you call `without_expiry()`.
- **A token for somebody else is refused.** When a token has an audience (`aud`) and you didn't say who you are, it's refused too.
- **A key inside a token is never used** (`jwk`, `jku`, `x5u`, `x5c` in the header).
- **Secrets are compared in constant time.** The signature is checked before anything in the claims is looked at.
- **Sizes are limited**: 16 KB for a token.
- **Visitors get a plain 401.** The reason goes to your log.

Anybody who has a signed token can read what's in it. Keep passwords and private things out. A `#[Sensitive]` field in the type is refused.

## Making a token

`jwt.sign(value, key)` makes a token from your own type, or a Map. It's good for an hour. For more, start with `claims`:

```binx
let token = jwt.claims(Session(user: 42))
  .issuer("https://shop.example")
  .subject("42")
  .audience("shop")
  .expires_in(900)
  .random_id()
  .claim("roles", ["clerk", "admin"])
  .sign(key)
```

| Function | Claim | What it says |
|---|---|---|
| `issuer(name)` | `iss` | Who made the token: your site's address |
| `subject(name)` | `sub` | Who it's about |
| `audience(name)` | `aud` | Who it's for. Call it again for each other one |
| `expires_in(seconds)` | `exp` | How long it's good for. 3600 unless you say otherwise |
| `expires_at(time)` | `exp` | The moment it stops being good |
| `never_expires()` | | No `exp`. A guard refuses it, unless you tell it `without_expiry()` |
| `not_before(time)` | `nbf` | It isn't good before this |
| `id(text)`, `random_id()` | `jti` | The token's own name, to refuse that one later |
| `claim(name, value)` | | Any other claim |
| `typ(kind)` | | The [kind of token](#kinds-of-tokens), in the header: `jwt.AccessToken`, say. `jwt.Jwt` unless you say otherwise |
| `header(name, value)` | | One more field in the header |
| `at(time)` | `iat` | The time it's made, instead of now: for tests |

It ends with `sign(key)`, [`encrypt(lock)`, `sign_and_encrypt(key, lock)`](#encrypted-tokens), or `json()` for the claims alone.

- `iat` (the time it was made) is always added.
- A claim that your type has itself, like `sub: String`, is kept. A call of the same name wins over it.
- A field that is `none` isn't written.
- `jwt.claims_json(text)` starts from JSON text.

### Kinds of tokens

A token says what it's for, so that one kind isn't taken for another:

| Kind | `typ` | |
|---|---|---|
| `jwt.Jwt` | `JWT` | What tokens say when nobody says otherwise |
| `jwt.AccessToken` | `at+jwt` | OAuth's access tokens |
| `jwt.LogoutToken` | `logout+jwt` | OpenID Connect's notice that somebody signed out |
| `jwt.DpopProof` | `dpop+jwt` | The proof that who sends a token owns its key |
| `jwt.SecurityEvent` | `secevent+jwt` | News about an account |
| `jwt.OtherType("order+jwt")` | yours | Any other |
| `jwt.NoType` | | It doesn't say |

## Checking a token

`jwt.read(token, key)` checks a token with the usual rules and gives your type. For more rules, make a guard once, when the program starts:

```binx
let auth = jwt.guard(key).issuer("https://shop.example").audience("shop").leeway(30)

let session: Session = auth.read(token)
```

| Rule | What it asks |
|---|---|
| `issuer(name)` | `iss` is this. Call it again to accept another one too |
| `audience(name)` | `aud` has this name. Called again, one of them is enough |
| `all_audiences()` | `aud` has every name you gave |
| `ignore_audience()` | Whoever it's for |
| `subject(name)` | `sub` is this |
| `typ(kind)` | This [kind of token](#kinds-of-tokens) only; called again, one of them is enough. Otherwise `jwt.Jwt`, `jwt.AccessToken` and `jwt.NoType` are accepted |
| `claim(name, value)` | The claim has exactly this value |
| `scope(name)` | `scope` (or `scp`) has this word. Otherwise it's a 403, not a 401 |
| `check(fn(token) -> !)` | Your own rule, the last one |
| `leeway(seconds)` | How far apart two clocks may be. 60 unless you say otherwise |
| `without_expiry()` | A token without `exp` is fine. An expired one still isn't |
| `max_age(seconds)` | Made at most this long ago |
| `require_not_before()` | It must have `nbf` |
| `ignore_issued_at()` | It may say it was made in the future |
| `max_size(bytes)` | The longest token read. 16384 unless you say otherwise |
| `inside(lock)` | Tokens come [encrypted](#encrypted-tokens) |
| `at(time)` | The time, instead of now: for tests |

Each call gives a new guard and leaves the old one as it was.

A rule of your own, for tokens that were taken back:

```binx
let auth = jwt.guard(key).check(fn(t) -> ! {
  if is_signed_out(t.id) {
    return Unauthorized("signed out")
  }
})
```

`auth.verify(token)` checks the same things and gives the token itself: `issuer`, `subject`, `audience`, `id`, `expires_at`, `not_before`, `issued_at`, `algorithm`, `encryption`, `key_id`, `alg`, `kind` and `payload` (the claims as JSON).

```binx
let t = auth.verify(token)
print("{t.subject} {t.text("city")} {t.scopes().join(", ")} {t.has_scope("orders")}")
let session: Session = t.read()
```

`t.token_type()` is one of the [kinds of tokens](#kinds-of-tokens). `t.algorithm` says how it was signed (`jwt.ES256`...) and `t.encryption` how it was encrypted (`jwt.A256GCMKW`...): each is `none` when it wasn't. The header's own words are in `t.alg` and `t.kind`.

`t.claim("roles")` gives any claim as a [jsonvalue](https://github.com/binx-packages/jsonvalue) value.

`jwt.unverified(token)` gives the same without checking anything. Use it to choose a guard by `t.issuer`, and then check the token with that guard. Never trust what it says.

## Web requests

Give a guard the `Authorization` header. In a route:

```binx
fn list_orders(req: http.Request) -> http.Response! {
  let session: Session = auth().user(req.header("Authorization"))
  http.text("the orders of {session.user}")
}
```

Here `auth()` is a function of yours that gives the guard. `examples/shop.bx` keeps the guard in a type with its routes instead.

`required` is for a filter, which lets a request in or not:

```binx
let app = http.routes().get("/prices", prices).before(fn(req) => auth.required(req.header("Authorization")))
```

A token can come from anywhere. For a cookie: `auth.user(req.cookie("session").text())`. Keep the cookie `SameSite`, as BinX's cookies are by themselves. Don't take tokens from the address: addresses end up in logs.

| Function | What it does |
|---|---|
| `user(sent)` | Checks what was sent, and gives the claims as your type |
| `visitor(sent)` | The same, and gives the whole token |
| `required(sent)` | The same, and gives nothing |
| `log(fn(error))` | A rule of the guard: this function is told why each one was refused |
| `challenge(sent)` | What the `WWW-Authenticate` header of a 401 says |
| `realm(name)` | The name of the protected part, for `challenge` |

`sent` is `Bearer` and a token, or a token by itself. `none` is a visitor without one.

What a visitor gets:

| Answer | When |
|---|---|
| 401 `sign in first` | No token, or one that isn't good |
| 403 `you may not do this` | A good token without the scope |
| 503 `try again later` | The keys can't be had |

The [jwks](https://github.com/binx-packages/jwks) package has a filter that also keeps the token for the route and writes `WWW-Authenticate`: `.around(auth.protect)`. It works with your own keys too, and needs the network permission.

## When a token is refused

A refused token is `Unauthorized`. The message says what was wrong, and `jwt.reason(e)` says it for a program:

```binx
let t = auth.verify(token) catch e {
  match jwt.reason(e) {
    Expired -> print("sign in again: {e.message}")
    _ -> print("{jwt.reason(e)}: {e.message}")
  }
  return
}
```

It printed `sign in again: jwt: the token expired 3600 seconds ago`.

| Reason | Text | What failed |
|---|---|---|
| `jwt.Malformed` | `malformed` | It isn't a token: its parts, base64url, JSON, or a standard claim of the wrong kind |
| `TooLarge` | `too_large` | Longer than `max_size` |
| `UnusableAlgorithm` | `algorithm` | `none`, or an algorithm that isn't here |
| `WrongKey` | `key` | No key of yours has that algorithm and name |
| `BadSignature` | `signature` | Another key signed it, or it was changed |
| `CantDecrypt` | `decrypt` | No lock of yours opens it |
| `UnknownCritical` | `critical` | It asks for something that isn't understood (`crit`) |
| `WrongType` | `type` | Another kind of token |
| `Expired`, `NoExpiry` | `expired`, `no_expiry` | `exp` |
| `NotYetValid` | `not_yet` | `nbf` |
| `FromTheFuture`, `TooOld` | `future`, `too_old` | `iat` |
| `WrongIssuer`, `WrongAudience`, `WrongSubject`, `WrongClaim` | `issuer`, `audience`, `subject`, `claim` | That claim isn't what you asked for |
| `UnfitClaims` | `claims` | The claims don't fit your type |
| `MissingScope` | `scope` | The scope isn't there. This one is `Forbidden` |
| `NoToken` | `missing` | The request has no token |
| `OtherReason` | | Not this package's: a rule of your own, say |

The text is the failure's field `reason`, for logs.

A key or a setting that can't be used is `Invalid`, with `WrongKey` or `BadSetting`. Keys that can't be fetched are `Unavailable`, with `NoKeys`.

These messages say too much for a visitor. `user`, `visitor` and `required` give the plain ones above, and send these to `log`.

## Keys

| Function | Key | Use it when |
|---|---|---|
| `hs256(secret)`, `hs384`, `hs512` | One secret text for both sides | The same program signs and checks |
| `es256(pem)`, `es384`, `es512` | ECDSA on P-256, P-384, P-521 | Others check your tokens: short signatures |
| `eddsa(pem)` | Ed25519 | The same, when the others know it |
| `rs256(pem)`, `rs384`, `rs512` | RSA | The others ask for it |
| `ps256(pem)`, `ps384`, `ps512` | RSA-PSS | The others ask for it |

`pem` is a private key (it signs and checks), a public key, or a certificate (they only check).

```binx
let key = jwt.generate(jwt.ES256)
print(key.private_pem())    // keep this one secret
print(key.pem())            // give this one to who checks your tokens
```

| Function | What it does |
|---|---|
| `key(algorithm, text)` | A key for `jwt.HS256`, `jwt.ES256`..., when the program chooses. `text` is a secret, PEM or a JWK |
| `secret(algorithm, bytes)` | An HMAC secret that isn't text |
| `generate(algorithm)` | A new key, named by its thumbprint |
| `jwk(text)` | A JSON Web Key |
| `weak_key(algorithm, text)` | `key`, but a short secret or an RSA key of 1024 bits is taken. Only for old systems that can't change |
| `signed_by(algorithm, public_pem, sign)` | A key that signs somewhere else: AWS KMS, Google Cloud KMS, a hardware module |

The algorithms, for `algorithm`: `jwt.HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` and `EdDSA`. `jwt.ALGORITHMS` lists them, and `jwt.PUBLIC_ALGORITHMS` those with a public key. One that comes from a setting is read with `jwt.Algorithm.from("ES256") -> Algorithm!`, which refuses any other text, `none` included. `algorithm.hash()` is its `crypto.Hash`, and `algorithm.is_secret()` says whether its key is a shared secret.

On a key: `named(id)` (the `kid` of its tokens), `public()`, `pem()`, `private_pem()`, `jwk()`, `private_jwk()`, `thumbprint()` ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)), `can_sign()`, `is_secret()`, `sign(bytes)`, `verify(bytes, signature)`.

## Keys that change

Give each key a name, and keep the old one until its last token has expired:

```binx
let set = jwt.keys([new_key.named("2027"), old_key.named("2026")])
let auth = jwt.guard(set)
let token = jwt.sign(session, set.first())
```

The token says which key signed it (`kid`), and the guard takes that one. A token without a name is tried with every key of its algorithm.

Others need your public keys to check your tokens. `set.jwks()` has them as text, without the private halves. This route gives them:

```binx
fn public_keys(_req: http.Request) -> http.Response! {
  http.Response(200, "application/json", key_set().jwks()?, [])
}
```

`jwt.jwks(text)` reads such a set. Keys that can't be used are left out, and `set.skipped` says why. A set can't have two keys of one name, or secrets next to public keys.

For a set of somebody else, `jwt.jwks_with(text, jwt.SetRules(...))` has three settings: `max_keys` (1000), `algorithms` (the ones to take, like `[jwt.RS256, jwt.ES256]`; all unless you say otherwise) and `rsa` (the algorithm of an RSA key that doesn't say its own, `jwt.RS256`, say; such keys are left out unless you say).

## Keys from somewhere else

For Google, Auth0, Keycloak and every address with a JWK Set, there is [jwks](https://github.com/binx-packages/jwks):

```
let auth = jwks.discover("https://accounts.google.com").audience("your-client-id")
```

For any other place, a database or Vault, write a type that implements `jwt.Keys`. A guard takes it like a key:

```binx
type FromDatabase implements jwt.Keys {
  fn matching(self, algorithm: jwt.Algorithm, kid: String) -> List[jwt.Key]! {
    [jwt.key(algorithm, find_key(kid)?)?]
  }
}
```

A key it gives for another algorithm than the token's is never used. In this example the token's header chooses the algorithm, and `jwt.key` refuses a key that isn't for it. Keep `HS256` secrets and public keys in different places.

| Function | What it does |
|---|---|
| `matching(algorithm, kid)` | The keys that may have signed a token with this header. `kid` is `""` when the token has none. An empty list when there's no such key, `Unavailable` when it can't be known now |
| `ready()` | Gets the keys now, for `auth.ready()` when the program starts. You can leave it out |

To sign with a key that never leaves AWS KMS or Vault, see `signed_by` in [Keys](#keys).

## Encrypted tokens

A signed token can be read by anybody who has it. An encrypted one can't. The lock is a secret of 32 bytes:

```binx
let lock = jwt.a256gcmkw(secret_bytes)
let token = jwt.claims(session).sign_and_encrypt(key, lock)
let session_again: Session = jwt.guard(key).inside(lock).read(token)
```

When one program makes and checks the tokens, the secret alone is enough. Who doesn't have it can't make one:

```binx
let token = jwt.claims(session).encrypt(lock)
let session_again: Session = jwt.sealed(lock).read(token)
```

| Lock | `algorithm` | What it is |
|---|---|---|
| `a256gcmkw(bytes)` | `jwt.A256GCMKW` | A new key for each token, encrypted with your secret. The one to choose |
| `a256gcm(bytes)` | `jwt.Dir` | Your secret encrypts each token itself. Change it before 4 billion tokens |
| `rsa_oaep(pem)` | `jwt.RsaOaep` | For someone's public key. It only encrypts: see [Limits](#limits) |
| `lock_jwk(text)` | | One of these, from a JWK |

The content is always encrypted with AES-256-GCM (`A256GCM`). `lock.named(id)` sets its `kid`. Call `inside` again with the old lock while you change locks.

## Other signed messages (JWS)

Any bytes can be signed the same way, not only claims:

```binx
let text = jwt.payload("\{\"order\": 7\}".to_bytes()).typ("order").sign(key)
let message = jwt.open(text, key)
print(message.payload.to_string() ?? "")    // {"order": 7}
```

| Function | What it does |
|---|---|
| `header(name, value)`, `typ(name)`, `cty(name)` | Fields of the header |
| `sign(key)` | The short form, with two dots |
| `sign_json([key, key])` | The JSON form, with one signature or several |
| `detached()` | Without the payload, which travels apart. Read it with `open_detached(text, bytes, keys)` |
| `unencoded()` | The payload is signed as it is ([RFC 7797](https://www.rfc-editor.org/rfc/rfc7797)) |
| `embed_key()` | The public key in the header, as ACME asks for |

`open` reads both forms. With several signatures one good one is enough, and `message.fitting` says which are. `message` has `payload`, `algorithm` (or `encryption`, after `decrypt`), `key_id`, `kind` (its `typ`, as it was written) and `header`.

`open_with(text, keys, jwt.Rules(...))` has limits: `max_size` (1 MB), `max_signatures` (16), `critical` (names in `crit` that your program looks at itself) and `payload`.

`open` checks no time and no audience. For a token, use a guard.

## Other encrypted messages (JWE)

```binx
let text = jwt.payload(photo).encrypt(lock)
let message = jwt.decrypt(text, [lock])
```

`encrypt_json([lock, lock])` writes the JSON form, for one reader or several. `beside(bytes)` adds data that's protected but not secret, for the JSON form. `decrypt_with(text, locks, jwt.Rules(...))` has the same limits as `open_with`.

## Compared with Go and Rust

| | jwt (BinX) | golang-jwt v5 | go-jose v4 | jsonwebtoken (Rust) |
|---|---|---|---|---|
| HS, RS, PS, ES256, ES384, EdDSA | yes | yes | yes | yes |
| ES512 | yes | yes | yes | no |
| `none` | never | behind a constant | no | no |
| Algorithm bound to the key | yes | only if you list the methods | you list them | you list them |
| Short HMAC secrets refused | yes | no | yes | no |
| `exp` required | yes | if you ask | no | yes |
| A token for somebody else refused when you gave no name | yes | no | no | yes |
| Your own claims type | yes | yes | yes | yes |
| JWK and JWK Sets | yes | no | yes | yes |
| Keys from an address, kept and refreshed | with jwks | with keyfunc | no | no |
| OpenID Connect discovery | with jwks | no | no | no |
| Token of a web request | from its header, with a plain 401 | from the request | no | no |
| Keys that sign elsewhere (KMS) | yes | your own method | yes | your own crypto provider |
| JWS in JSON, several signatures, detached | yes | no | yes | JSON with one signature |
| JWE | AES-256-GCM only | no | yes, every algorithm | no |

## Speed

Microseconds for one token, lower is better: the best of three runs, taking turns, on an Apple M1 with other programs running. Go 1.25 with golang-jwt 5.3.1, Rust with jsonwebtoken 10.4 (aws-lc).

| | BinX | BinX, tuned (`--unchecked`) | Go | Rust |
|---|---|---|---|---|
| HS256, make | 3.7 | 3.8 | 2.5 | 1.0 |
| HS256, check | 3.1 | 3.1 | 4.7 | 2.2 |
| RS256, make | 2,512 | 2,495 | 1,296 | 824 |
| RS256, check | 73.7 | 73.3 | 36.5 | 18.3 |
| ES256, make | 24.5 | 24.5 | 27.5 | 28.0 |
| ES256, check | 56.6 | 56.8 | 65.8 | 48.2 |
| EdDSA, make | 79.5 | 79.6 | 23.8 | 14.1 |
| EdDSA, check | 110 | 111 | 51.7 | 31.6 |

BinX is faster than Go at checking HS256 tokens and at both sides of ES256, and the fastest of the three at making ES256 tokens. It loses the others. For RSA and EdDSA nearly all the time is the signature itself, in `std/crypto` (mbedTLS and Monocypher, in C); Go and Rust have assembly for them. That is also why the tuned build changes nothing.

`bench/run.sh` runs it. Each program signs a type with four fields, an issuer, an audience and an expiry, and checks the same.

## Limits

`std/crypto` doesn't have these, so this package doesn't either:

- **Opening RSA-OAEP messages.** You can encrypt for someone's RSA key, and they can read it. You can't be the one who reads. RSA-OAEP-256 is missing in both directions.
- **ECDH-ES**, encryption for an elliptic curve key.
- **AES-128 and AES-192**, AES-CBC with HMAC (`A128CBC-HS256` and family), and AES key wrap (`A128KW`, `A256KW`). `PBES2` needs key wrap too.
- **ES256K** (the curve of Bitcoin) and **Ed448**.
- **RSA private keys in a JWK without their primes** (`n`, `e` and `d` only). Every usual tool writes the primes.

These are left out on purpose:

- `none`, and `RSA1_5` encryption, which has a known attack.
- Compressed encrypted messages (`zip`). A small message can grow without end, and compression can leak what's inside.
- Keys from a token's own header. For ACME, where that's the rule, read `message.header`.
- RSA keys with more than two primes, under 2048 bits (`weak_key` takes 1024) or over 8192.

And to know:

- A signed token can't be taken back before it expires. Make it short (15 minutes), or keep a list and use `check`.
- When the JSON has the same name twice, the last one counts, as in Go.

## Tests

`./test.sh` runs 66 tests, and every line of the package runs (100%).

- The examples of RFC 7515, 7517, 7520, 7638, 7797 and 8037. The token of RFC 7519 is the first one of RFC 7515. The examples of RFC 7516 and 7518 use encryption that `std/crypto` doesn't have.
- Project Wycheproof: 401 tests for signatures, with the private key and with the public one when there is one, 26 for keys and 9 for encryption (2 of those use only AES-GCM and are read, the others are refused). Seven answers for signatures differ from the file, and `tests/vectors_test.bx` says why for each. Mostly the file has a mistake, or this package is stricter.
- `interop/run.sh`: tokens and messages exchanged both ways with golang-jwt and go-jose. The last run read 9,000 texts from Go, and Go read 18,928 from BinX. On 1,000 tokens with random claims, both accepted and refused the same ones.
- 6,000 spoiled tokens, messages and key sets, random bytes as keys, and JSON nested 100,000 deep.

## License

[Apache License, Version 2.0](LICENSE). [NOTICE](NOTICE) says where the test data comes from. [CONTRIBUTING.md](CONTRIBUTING.md) says how to help.
