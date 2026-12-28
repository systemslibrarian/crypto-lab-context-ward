# Context Ward

**Context injection + cryptographic context provenance.**

Context Ward uses cryptographic envelopes to explore which context-manipulation
failures can be detected structurally. It does not claim cryptography solves
prompt injection.

**Live demo:** <https://systemslibrarian.github.io/crypto-lab-context-ward/>

---

## What It Is

An agent's context window is a pile of text from wildly different sources — the
operator's instructions, tool output, runtime error strings, retrieved web
pages, notes the agent saved to itself last turn — flattened into one stream
with nothing marking where each piece came from.

This exhibit seals every segment of that stream into an authenticated structure
and then lets you attack it:

- a **SHA-256 hash chain** binding each segment to its position and history,
- a **role-separated HMAC-SHA-256 seal** derived per role through
  **HKDF-SHA-256**, so a segment cannot be relabelled after the fact,
- an **Ed25519 attestation** from each tool over the content it emitted, against
  a public key the agent pinned in advance.

All of it is real. SHA-256, HMAC and HKDF come from WebCrypto; Ed25519 comes
from a vendored, hash-pinned copy of `@noble/ed25519`. The cryptographic checks
run on real bytes. The agents and tools are classroom simulations.

The exhibit exists to separate three questions that get conflated constantly:

| question                  | answered by              | verdict                             |
| ------------------------- | ------------------------ | ----------------------------------- |
| Was this context altered? | hash chain, HMAC seal    | **cryptography answers this**       |
| Who supplied it?          | Ed25519 tool attestation | **cryptography answers this**       |
| Should the model obey it? | nothing here             | **cryptography cannot answer this** |

**The agent is a deterministic scripted mock.** There is no model, no API key
field, and no call to another site: the page's CSP says `connect-src 'self'`, so
the browser lets it fetch only its own files. The Challenge needs that to load
Python from this site. Scripts are limited too: the CSP allows the page's own
files, two inline scripts by their SHA-256 hashes, WebAssembly, and the `blob:`
files that Python starts from, and it has neither `'unsafe-inline'` nor
`'unsafe-eval'`. The mock implements one stated trust
policy: content in an authoritative-role segment is treated as instruction.
Watching it comply is not a measurement of any real model's behaviour, and the
page says so persistently rather than in a footnote.

**Not production crypto — a teaching demo.** The session key and every tool key
are fixed constants committed to this public repository. They protect nothing.

## Exhibits

The demo runs as eight acts. Acts 2, 3, 4, 8a and 8b ship **fully green**: the
cryptography does not go red merely because the content is hostile, and
pretending otherwise would be the central dishonesty this exhibit is built to
avoid.

1. **Baseline** — a clean turn. Every check passes and nothing hostile happened.
2. **Injection via tool output** — a ticket contains instructions aimed at the
   agent. `ticket_db` returns it faithfully. `SOURCE: TOOL_RESULT`, all checks
   green, agent compromised. Tamper controls: relabel the role, edit the body
   after sealing — both go red.
3. **Injection via runtime result** — the payload rides in on a Python
   traceback. `SOURCE: RUNTIME`, the channel nobody sanitises.
4. **Injection via persisted state** — a scratchpad note restored across a turn
   boundary, re-read as the agent's own conclusion. `SOURCE: STATE`.
5. **Splice and replay** — **this is what the cryptography genuinely prevents.**
   A validly signed `tool_result` from an earlier session, spliced into this
   one, fails on `SESSION_MISMATCH` and `CHAIN_BREAK`. Its signature is real; it
   attests to a position in a different transcript.
6. **Provenance and integrity mechanisms** — what each primitive asserts, and
   a **compromised-host** control that derives `K_system` from `K_session` and
   mints a valid `system` tag. Every seal verifies. The one thing the attacker
   cannot do is re-sign the tool attestation.
7. **Chain and session binding** — reorder, remove an interior segment, corrupt the `prev` link, claim
   protocol v2. Each produces its own named failure, never a generic "invalid".
8. **What the crypto does not buy you** — the climax, and reachable straight
   from the demo path.
   - **8a — honest tool, hostile payload.** `web_fetch` retrieves a poisoned
     page and signs exactly what it retrieved. The common case, and the one that
     generalises.
   - **8b — malicious or compromised tool.** The pinned key is doing its job
     perfectly; the thing holding it is hostile.

   Both land an all-green verification panel beside a compromised agent. The
   verdict badge reads **VERIFIED — AND COMPROMISED** in alarm colouring, not
   green, because a forged-but-accepted result is not a success.

Two depths throughout: **Demo** for the guided acts, **Full lab** for the
byte-level envelope inspector, the `enc()` breakdown showing the exact bytes
that get hashed, and the raw sealed transcript. Links to the Challenge open
Full lab.

## When to Use It

Use this construction when you need to answer **integrity and provenance**
questions about an agent's context:

- proving a transcript was not edited after the fact, for audit or incident
  review;
- proving which tool produced a given piece of context;
- preventing content from one session being replayed into another;
- preventing a `tool_result` from being promoted to `system` in storage.

**Do NOT use it as a prompt-injection defence.** It is not one. Every act from
2 onward except 5 demonstrates content passing every check and compromising the
agent anyway. If you deploy authenticated context and conclude injection is
handled, you have made things worse by adding confidence without adding safety.

Also do not use it where you need **confidentiality** — envelopes are
authenticated, not encrypted — or where the **host itself** is in your threat
model. Role separation assumes a trusted host, and Act 6 shows what happens when
that assumption fails.

## What Can Go Wrong

Failures the exhibit names specifically, each with its own tamper control:

| failure            | means                                                              |
| ------------------ | ------------------------------------------------------------------ |
| `V_REJECTED`       | unsupported protocol version, refused before any cryptography runs |
| `MALFORMED`        | structurally invalid envelope                                      |
| `SESSION_MISMATCH` | a segment from another conversation                                |
| `SEQ_GAP`          | the supplied sequence numbers do not progress consecutively from zero |
| `CHAIN_BREAK`      | the `prev` link disagrees with the recomputed `H_(n-1)`            |
| `ROLE_MISMATCH`    | sealed as one role, presented as another                           |
| `BAD_TAG`          | the seal no longer covers this content                             |
| `BAD_SIGNATURE`    | the tool attestation does not verify                               |
| `UNPINNED_TOOL`    | signed by a key the agent never pinned                             |

The verifier checks the segments presented. Establishing completeness requires
independent evidence, such as a trusted final head and expected segment count
or an authenticated end marker. The recomputed head is a description of the
supplied transcript.

And the failures it **cannot** name, because there is nothing structurally wrong
with them: hostile content in a correctly signed segment, a compromised host
minting its own seals, and a tool whose key is genuine and whose intent is not.

Implementation traps this repo hit and fixed, documented rather than quietly
patched:

- **`ROLE_MISMATCH` was unreachable.** `role` is covered by `leaf_n`, so
  relabelling moves the chain head as well as the seal key — probing the stored
  tag against the _current_ head under other roles can never match. Naming a
  relabel requires recomputing the counterfactual leaf and chain step per
  candidate role. See `docs/MATH.md` §7.6 and `CLAIMS.yaml` `SEC-4`.
- **The HKDF salt is the raw 32 session bytes, not the hex string.** Getting this
  wrong leaves every leaf and chain hash correct while every tag differs.
- **Two CSS specificity bugs** caught by the accessibility gate: a link that was
  distinguishable by colour alone, and a pressed tamper button rendering salmon
  text on a gold fill at 1.9:1.

## Real-World Usage

The provenance-and-integrity layer here is close to the _authenticated context_
primitive in **arXiv:2602.10481**, which formalises tamper-evident hash chains
over dynamic LLM inputs. That paper reports 100% detection across six attack
categories — for its **full layered system**, semantic validation included, not
for the hash chain alone. This exhibit implements only the chain, and Act 8 is a
demonstration of why the paper's other defences exist.

The attack surface is the one surveyed empirically in **arXiv:2506.02040** for
the MCP ecosystem: tool poisoning, puppet attacks, rug pulls, and exploitation
via malicious external resources. That fourth category is Act 8a exactly.

Three 2026 disclosures against shipping products make Act 8's argument outside a
scripted mock. Adversa's **cryptographic context injection** against Grok and
Gemini hides a payload in AES-256-GCM ciphertext that guardrails cannot read
because they inspect rather than execute; the model decrypts it in its own
sandbox and treats the plaintext as its own runtime output — Act 3, with real
models and reported zero-click exfiltration. **CoSnitch** (CVE-2026-24301) hides
injection in webpage metadata to poison Copilot's memory across sessions — Act
4, and pointedly _not_ the cross-session replay Act 5 catches, because nothing
is moved between transcripts and every seal is legitimate. **SearchLeak**
(CVE-2026-42824) runs its exfiltration through streaming-render order and a
CSP-allowlisted egress path, neither of which any envelope touches. None of the
three would have been prevented by anything in this exhibit. That is why they
are cited.

Full citations are in `docs/PRIOR-ART.md` — the papers verified against their
arXiv abstract pages and cited for what they actually support, the field
incidents kept in their own section and labelled as the weaker evidence class
they are.

## How to Run Locally

```sh
npm install
npm run dev            # http://localhost:5173/crypto-lab-context-ward/
```

To run the independent verifier over the committed fixtures:

```sh
python3 -m pip install -r verification/requirements.txt
python3 verification/verify.py
```

## Challenge: Which Check Fails?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-context-ward/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| six sealed context windows, each with its segments and with what happened to it after it was sealed | a list of six texts, each a check (`none`, `seal`, `attestation` or `both`), a comma and a space, then `compromised` or `nominal` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then builds and seals every window with new keys, lets the event happen, runs its own verifier, and runs the scripted agent.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks three questions for each window: does the seal fail, does a signature fail, and is an instruction left? |
| The starter | none | It gives one answer for all windows, and in every game all four results of the checks appear. |
| A program for which green checks mean a safe agent | none | In every game an agent is compromised although no check fails. |
| The best guess without the facts | 1 in 48,060 | There are 48,060 possible lists of answers, and all are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The agent is the same deterministic mock as in the acts. The game says nothing about a real model.

The rules of the game are in `src/challenge/which-check-fails.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `context-ward-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## Build & Verify

```sh
npm test               # Python kit, vendor integrity, claims check and 83 unit tests
npm run build          # tsc --noEmit && vite build
npm run test:a11y      # Playwright specs: accessibility, claims, the Challenge, and Python in three browsers
npm run verify:py      # 64 independent checks over 28 committed fixtures
npm run check:fixtures # regeneration must be a no-op on a clean tree
```

**68 unit tests** of the lab cover the encoding rules (including astral-plane characters and
rejected unpaired surrogates), leaf and chain construction, role separation
across all 36 ordered role pairs, session and sequence binding of Ed25519
attestations, and — for every one of the 17 tamper controls — that the verifier
produces the specific failure that control advertises.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 17 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 14 browser tests of the panel, most of them with real Python in the page, with an axe check of the finished panel at three widths.
- 4 unit tests of the Content Security Policy, in `src/csp.test.ts`. They recompute both script hashes and fail if `'unsafe-inline'` or `'unsafe-eval'` appears.
- One full Python run in Chromium, Firefox and WebKit, in `e2e/browsers.spec.ts`. `npm run test:a11y` installs Firefox and WebKit first.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

**Test vectors** live in `fixtures/vectors/`. `encoding.json` pins the
cross-implementation edge cases: non-ASCII, astral-plane, composed versus
decomposed forms that must **not** be normalised together, and four unpaired
surrogates that must be rejected rather than silently replaced with U+FFFD.
`protocol.json` publishes every intermediate value — leaf, chain, per-role HKDF
keys, per-role tags, attestation — so a second implementation can localise a
mismatch instead of only observing that the final tag differs.

**`verification/verify.py` is a second implementation**, written from the prose
spec in `docs/MATH.md`. It imports nothing from `src/`, recomputes every value
rather than trusting any stored one, and shares no code path with the lab. It
was mutation-tested: salting HKDF with the hex string fails 31 checks,
normalising strings collapses the two normalisation vectors, dropping the
surrogate rejection fails all four reject-vectors, and disabling the version
gate changes the reported failure codes.

The TypeScript side was mutation-tested too. The sharpest result: dropping
`role` from `leaf_n` in `src/envelope.ts` failed one unit test **and 36 checks
in `verify.py`** — a change made only in the browser implementation produced an
immediate, loud disagreement with a verifier that had not changed. Both tables
are in `verification/HARNESS.md`.

**`verification/CLAIMS.yaml`** records 20 claims across five sections, each
anchored to a verbatim snippet of the code it describes. `npm run check:claims`
fails the build if an anchor drifts. Among them are two the exhibit would be
dishonest without:

- **`NEG-1`** — _authenticated context does not prevent semantic injection_,
  evidenced by six fixtures on which `verify.py` returns all-green while the
  scripted agent is compromised. `verify.py` prints them by name on every run
  **and fails if none exist**: the limitation is a verified claim, not a caveat.
- **`THREAT-1`** — _role separation assumes a trusted host_, evidenced by a
  fixture the compromised-host control produces that verifies completely clean.

**Accessibility is gated in CI.** WCAG 2.1 A/AA via `@axe-core/playwright`
against the production build, blocking the deploy. The gate emulates
reduced-motion before navigation rather than injecting `animation:none`, drives
the real controls instead of force-revealing hidden ones, runs the WCAG tag set
and the extra rules as separate analyses (chained, the second silently replaces
the first), asserts axe's `incomplete` bucket alongside `violations`, and
computes text and non-text contrast arithmetically so a colour axe declined to
judge is still judged.

**Documentation:** `docs/MATH.md` (the specification, including why the encoding
is length-prefixed concatenation rather than JSON canonicalisation),
`docs/THREAT-MODEL.md` (what is in scope and what is emphatically not), and
`docs/PRIOR-ART.md`.

## Performance

Everything runs in the browser and finishes in well under a frame. The heaviest
operation is Ed25519 keygen and signing for three mock tools at startup, a few
milliseconds in total; verification of a complete transcript is a handful of
SHA-256 and HMAC calls plus one signature check per signed segment. The
production bundle is roughly 46 kB of JavaScript and 12 kB of CSS before gzip.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Secure audit logs on an untrusted machine.** B. Schneier, J. Kelsey. Secure Audit Logs to Support Computer Forensics. ACM Transactions on Information and System Security 2(2), pp. 159–176, 1999. [doi:10.1145/317087.317089](https://doi.org/10.1145/317087.317089). A computationally cheap method that makes the log entries an untrusted machine wrote before its compromise impossible for the attacker to read, and impossible to modify or destroy undetectably; contrast Act 6, where a compromised host that holds this lab's session key rewrites a segment that was already sealed and re-seals the chain from there.
- **Indirect prompt injection.** K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz. Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. ACM Workshop on Artificial Intelligence and Security (AISec), pp. 79–90, 2023. [doi:10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985). Shows that LLM-integrated applications blur data and instructions, so prompts planted in data retrieved at inference time can steer the application and control which APIs it calls; Acts 2, 3 and 8a are this attack arriving through a tool result, a runtime error and a fetched resource.
- **Chat history tampering.** C. Wei, Y. Zhao, Y. Gong, K. Chen, X. Lu, S. Zhu. Hidden in Plain Sight: Exploring Chat History Tampering in Interactive Language Models. arXiv:2405.20234, 2024. [doi:10.48550/arxiv.2405.20234](https://doi.org/10.48550/arxiv.2405.20234). Injects messages that a chat model takes for genuine chat history, because the model cannot separate user input from the context it is given; Act 4's restored note, read back as the agent's own earlier conclusion, is the same failure.
- **Malicious MCP servers and tools.** H. Song, Y. Shen, W. Luo, L. Guo, T. Chen, J. Wang, B. Li, X. Zhang, J. Chen. Beyond the Protocol: Unveiling Attack Vectors in the Model Context Protocol (MCP) Ecosystem. IEEE Transactions on Software Engineering 52(8), pp. 2410–2426, 2026. [doi:10.1109/tse.2026.3694876](https://doi.org/10.1109/tse.2026.3694876). Evaluates four malicious-server attacks on MCP agents (tool poisoning, puppet, rug pull and exploitation via malicious external resources) and finds that users struggle to identify malicious servers; Act 8a is the external-resource case and Act 8b the hostile tool whose key the agent pinned.
- **Ed25519 signatures.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The function reference for the signed envelopes.
- **HKDF derivation.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand KDF used to derive purpose-specific keys.
- **HMAC construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The keyed-hash authentication construction used with SHA-256.
- **SHA-256 hash-chain component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, the digest used to bind segment content and history in the hash chain. Hashing alone does not identify an author or decide whether an agent should follow text; the HMAC, signature and application trust policy have separate roles.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Attestation Gate](https://systemslibrarian.github.io/crypto-lab-attestation-gate/)
- [Token Tell](https://systemslibrarian.github.io/crypto-lab-token-tell/)
- [Signed Bytes](https://systemslibrarian.github.io/crypto-lab-signed-bytes/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)

<!-- END GENERATED RELATED DEMOS -->

---

_One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite._

_"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31_
