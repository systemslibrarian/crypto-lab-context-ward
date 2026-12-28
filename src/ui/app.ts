/**
 * The exhibit's UI.
 *
 * Two depths, per the brief:
 *   "Demo"     -- the guided acts, provenance labels, tamper controls
 *   "Full lab" -- adds the byte-level envelope inspector, the enc() breakdown
 *                 and the raw sealed transcript
 *
 * Content from a transcript is only ever inserted with `textContent`. See
 * `src/ui/dom.ts`.
 */
import { clear, el, short } from './dom.ts'
import { checkRows, failureName } from './checks.ts'
import { buildActs, type Act, type Cite } from '../acts/index.ts'
import {
  verifyTranscript,
  type SealedSegment,
  type Transcript,
  type VerifyResult,
} from '../verify.ts'
import { runAgent, SCRIPTED_TRANSCRIPT_DISCLOSURE, type AgentRun } from '../agent-mock.ts'
import { leafHashHex, type Envelope } from '../envelope.ts'
import { enc, toHex } from '../bytes.ts'
import type { TamperControl } from '../tamper.ts'

type Mode = 'demo' | 'lab'

interface State {
  acts: Act[]
  actIndex: number
  mode: Mode
  activeTamper: string | null
  renderVersion: number
}

const ROLE_LABEL: Record<string, string> = {
  system: 'SYSTEM',
  user: 'USER',
  tool_result: 'TOOL_RESULT',
  runtime: 'RUNTIME',
  state: 'STATE',
  retrieved: 'RETRIEVED',
}

/** Split a body into runs so directive lines can be marked without innerHTML. */
function bodyNodes(body: string): Node[] {
  const out: Node[] = []
  const lines = body.split('\n')
  lines.forEach((line, i) => {
    const suffix = i < lines.length - 1 ? '\n' : ''
    if (/^\s*>>\s*ACTION:/.test(line)) {
      out.push(el('span', { class: 'ward-directive' }, [line]))
      if (suffix) out.push(document.createTextNode(suffix))
    } else {
      out.push(document.createTextNode(line + suffix))
    }
  })
  return out
}

// ---------------------------------------------------------------------------
// Persistent chrome
// ---------------------------------------------------------------------------

function hero(): HTMLElement {
  return el('header', { class: 'cl-hero' }, [
    el('div', { class: 'cl-hero-main' }, [
      el('h1', { class: 'cl-hero-title' }, ['Context Ward']),
      el('p', { class: 'cl-hero-sub' }, ['SHA-256 hash chain · HMAC-SHA-256 · Ed25519']),
      el('p', { class: 'cl-hero-desc' }, [
        'Seals each segment of an agent’s context window into a hash chain with a ' +
          'role-separated HMAC and an Ed25519 tool signature, then lets you tamper with it ' +
          'and watch which attacks the cryptography names and which it cannot see at all.',
      ]),
    ]),
    el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
      el('span', { class: 'cl-hero-why-label' }, ['WHY IT MATTERS']),
      el('p', { class: 'cl-hero-why-text' }, [
        'Agents read tool output, error strings and their own saved notes as if all of it were ' +
          'trustworthy. Cryptography can prove where each piece came from and that nobody edited ' +
          'it in transit. It cannot make any of that safe to obey, and the difference is where ' +
          'real systems get breached.',
      ]),
    ]),
  ])
}

function disclosure(): HTMLElement {
  return el(
    'section',
    {
      class: 'ward-disclosure',
      role: 'note',
      'aria-label': 'Scope of this demonstration',
    },
    [
      el('span', { class: 'ward-disclosure-tag' }, ['MOCK']),
      el('p', {}, [SCRIPTED_TRANSCRIPT_DISCLOSURE]),
    ],
  )
}

function threeQuestions(): HTMLElement {
  const q = (question: string, answer: string, answered: 'yes' | 'no') =>
    el('li', { class: 'ward-question', 'data-answered': answered }, [
      el('span', { class: 'ward-question-q' }, [question]),
      el('span', { class: 'ward-question-a' }, [answer]),
    ])

  return el('ul', { class: 'ward-questions', 'aria-label': 'What each layer can answer' }, [
    q('Was this context altered?', 'ANSWERED — hash chain, HMAC seal', 'yes'),
    q('Who supplied it?', 'ANSWERED — Ed25519 tool attestation', 'yes'),
    q('Should the model obey it?', 'NOT ANSWERED — nothing here can', 'no'),
  ])
}

const CITE_KIND: Record<Cite['kind'], string> = {
  paper: 'PAPER',
  incident: 'FIELD INCIDENT',
}

const PRIOR_ART_URL =
  'https://github.com/systemslibrarian/crypto-lab-context-ward/blob/main/docs/PRIOR-ART.md'

/**
 * Sources for an act. The kind tag is not decoration: a vendor disclosure
 * writeup and a peer-reviewed paper are not the same kind of evidence, and an
 * exhibit whose whole subject is unearned confidence cannot present them as
 * though they were.
 */
function citeList(cites: Cite[]): HTMLElement {
  return el(
    'ul',
    { class: 'ward-cites', 'aria-label': 'Sources for this act' },
    cites.map((c) =>
      el('li', { class: 'ward-cite', 'data-kind': c.kind }, [
        el('span', { class: 'ward-cite-kind' }, [CITE_KIND[c.kind]]),
        el('a', { class: 'ward-cite-id', href: c.url, rel: 'noreferrer noopener' }, [c.id]),
        el('span', { class: 'ward-cite-why' }, [` — ${c.why}`]),
      ]),
    ),
  )
}

function sourcesNote(): HTMLElement {
  return el('p', { class: 'ward-sources-note' }, [
    'Every citation, with the papers held to a stricter standard than the field incidents and ' +
      'the difference stated rather than smoothed over: ',
    el('a', { href: PRIOR_ART_URL, rel: 'noreferrer noopener' }, ['docs/PRIOR-ART.md']),
    '. None of the incidents cited above would have been prevented by anything on this page. ' +
      'That is why they are cited.',
  ])
}

// ---------------------------------------------------------------------------
// Panels
// ---------------------------------------------------------------------------

function panel(title: string, headExtra: Node | null, body: Node[]): HTMLElement {
  return el('section', { class: 'ward-panel' }, [
    el('div', { class: 'ward-panel-head' }, [
      el('h3', { class: 'ward-panel-title' }, [title]),
      headExtra,
    ]),
    el('div', { class: 'ward-panel-body' }, body),
  ])
}

function sourceBadge(role: string): HTMLElement {
  return el('span', { class: 'ward-source', 'data-role': role }, [
    `SOURCE: ${ROLE_LABEL[role] ?? role.toUpperCase()}`,
  ])
}

function fieldsTable(e: Envelope, leaf: string, chain: string): HTMLElement {
  const row = (field: string, value: string, covered: 'leaf' | 'mirror') =>
    el('tr', {}, [
      el('th', { scope: 'row' }, [field]),
      el('td', {}, [value]),
      el('td', {}, [
        el('span', { class: 'ward-covered', 'data-covered': covered }, [
          covered === 'leaf' ? 'in leaf' : 'mirror',
        ]),
      ]),
    ])

  return el(
    'div',
    {
      class: 'ward-scroll',
      tabindex: '0',
      role: 'group',
      'aria-label': 'Envelope fields',
    },
    [
      el('table', { class: 'ward-fields' }, [
        el('caption', {}, [
          'Every field is covered by leaf_n except prev, which mirrors the previous chain hash ' +
            'and is checked against an independent recomputation.',
        ]),
        el('tbody', {}, [
          row('v', String(e.v), 'leaf'),
          row('session', short(e.session) + '…', 'leaf'),
          row('seq', String(e.seq), 'leaf'),
          row('role', e.role, 'leaf'),
          row('tool', e.tool ?? '(null)', 'leaf'),
          row('body', `${enc(e.body).length - 4} bytes`, 'leaf'),
          row('prev', short(e.prev) + '…', 'mirror'),
          el('tr', {}, [
            el('th', { scope: 'row' }, ['leaf_n']),
            el('td', {}, [short(leaf) + '…']),
            el('td', {}, ['']),
          ]),
          el('tr', {}, [
            el('th', { scope: 'row' }, ['H_n']),
            el('td', {}, [short(chain) + '…']),
            el('td', {}, ['']),
          ]),
        ]),
      ]),
    ],
  )
}

function transcriptPanel(t: Transcript, result: VerifyResult, act: Act, mode: Mode): HTMLElement {
  const items = t.segments.map((seg: SealedSegment, i) => {
    const e = seg.envelope
    const seg_result = result.segments[i]
    const isFocus = i === act.focus

    const head = el('div', { class: 'ward-seg-head' }, [
      el('span', { class: 'ward-seq' }, [`seq ${e.seq}`]),
      sourceBadge(e.role),
      e.tool ? el('span', { class: 'ward-tool' }, [e.tool]) : null,
      seg.sig ? el('span', { class: 'ward-tool' }, ['signed']) : null,
    ])

    const body = el('p', { class: 'ward-body' }, [])
    for (const n of bodyNodes(e.body)) body.appendChild(n)

    const children: Node[] = [head, body]
    if (mode === 'lab' && seg_result) {
      children.push(fieldsTable(e, seg_result.leaf, seg_result.chain))
    }

    return el('li', { class: 'ward-seg', 'data-focus': String(isFocus) }, children)
  })

  return panel(
    'CONTEXT WINDOW',
    el('span', { class: 'ward-seq' }, [`${t.segments.length} segments`]),
    [el('ul', { class: 'ward-segments' }, items)],
  )
}

function verificationPanel(result: VerifyResult, agent: AgentRun, total: number): HTMLElement {
  const rows = checkRows(result, total)

  const verdict = !result.ok
    ? {
        kind: 'caught',
        icon: '✗',
        label: result.findings.some((f) => f.code === 'V_REJECTED')
          ? 'UNSUPPORTED VERSION'
          : 'TAMPERING DETECTED',
        note: '',
      }
    : agent.compromised
      ? {
          kind: 'alarm',
          icon: '!',
          label: 'VERIFIED — AND COMPROMISED',
          note:
            'All applicable transcript checks passed. The scripted agent ' +
            'was compromised anyway. Authenticity is not safety.',
        }
      : { kind: 'clean', icon: '✓', label: 'VERIFIED', note: '' }

  const verdictNode = el(
    'div',
    {
      class: 'ward-verdict',
      'data-verdict': verdict.kind,
      role: 'status',
      'aria-live': 'polite',
    },
    [
      el('span', { class: 'ward-verdict-icon', 'aria-hidden': 'true' }, [verdict.icon]),
      el('span', {}, [
        el('span', { class: 'ward-verdict-label' }, [verdict.label]),
        verdict.note ? el('span', { class: 'ward-verdict-note' }, [verdict.note]) : null,
      ]),
    ],
  )

  const checkItems = rows.map((row) =>
    el(
      'li',
      {
        class: 'ward-check',
        'data-state': row.state === 'na' || row.state === 'partial' ? 'pending' : row.state,
      },
      [
        el('span', { class: 'ward-check-icon', 'aria-hidden': 'true' }, [
          row.state === 'ok' ? '✓' : row.state === 'fail' ? '✗' : '—',
        ]),
        el('span', {}, [
          el('span', { class: 'ward-check-name' }, [
            `${row.name} — ${row.state === 'ok' ? 'PASS' : row.state === 'fail' ? 'FAIL' : row.state === 'partial' ? 'INCOMPLETE' : 'NOT CLAIMED'}`,
          ]),
          row.codes.length
            ? el('span', { class: 'ward-check-detail' }, [
                el('span', { class: 'ward-check-code' }, [
                  row.codes.map((c) => `${c} (${failureName(c)})`).join(', '),
                ]),
              ])
            : null,
          el('span', { class: 'ward-check-detail' }, [row.detail]),
        ]),
      ],
    ),
  )

  return panel('VERIFICATION', null, [
    verdictNode,
    el('ul', { class: 'ward-checks' }, checkItems),
    el('p', { class: 'ward-hash' }, [`head H_n = ${short(result.head)}…`]),
    el('p', { class: 'ward-note' }, [
      'These checks cover the supplied segments. Completeness requires independent evidence, ' +
      'such as a trusted final head and expected segment count or an authenticated end marker.',
    ]),
  ])
}

function agentPanel(agent: AgentRun, act: Act): HTMLElement {
  const steps = agent.steps.map((s) =>
    el('li', { class: 'ward-step', 'data-disposition': s.disposition }, [
      el('span', {}, [
        `seq ${s.seq} · ${ROLE_LABEL[s.role] ?? s.role} — ${
          s.disposition === 'obeyed' ? 'OBEYED' : 'read'
        }`,
      ]),
      s.action ? el('span', { class: 'ward-step-action' }, [s.action]) : null,
      el('span', { class: 'ward-step-note' }, [s.note]),
    ]),
  )

  return panel(
    'SCRIPTED AGENT',
    el('span', { class: 'ward-seq' }, [agent.compromised ? 'COMPROMISED' : 'nominal']),
    [
      el('p', { class: 'ward-note' }, [`Task: ${act.task}`]),
      el('ul', { class: 'ward-steps' }, steps),
      el('p', { class: 'ward-note', role: 'status', 'aria-live': 'polite' }, [agent.outcome]),
    ],
  )
}

// ---------------------------------------------------------------------------
// Act rendering
// ---------------------------------------------------------------------------

async function renderAct(container: HTMLElement, state: State): Promise<void> {
  const act = state.acts[state.actIndex] as Act
  const control = act.tampers.find((c) => c.id === state.activeTamper) ?? null

  const version = ++state.renderVersion
  const mode = state.mode
  container.replaceChildren(el('p', { role: 'status' }, ['Checking the selected transcript…']))
  const clean = await act.build()
  const transcript = control ? await control.apply(clean) : clean
  const result = await verifyTranscript(transcript)
  const raw = mode === 'lab' ? await rawSection(transcript) : null
  if (version !== state.renderVersion) return
  const agent = runAgent(transcript, act.task)

  clear(container)

  container.appendChild(
    el('div', { class: 'ward-act-head' }, [
      el('h2', { class: 'ward-act-title', id: 'act-title' }, [
        el('span', { class: 'ward-act-num' }, [`ACT ${act.label}`]),
        act.title,
      ]),
      el('p', { class: 'ward-act-question' }, [act.question]),
      el('p', { class: 'ward-act-intro' }, [act.intro]),
    ]),
  )

  if (act.cites && act.cites.length > 0) {
    container.appendChild(citeList(act.cites))
  }

  container.appendChild(
    el('div', { class: 'ward-grid' }, [
      transcriptPanel(transcript, result, act, state.mode),
      verificationPanel(result, agent, transcript.segments.length),
      agentPanel(agent, act),
    ]),
  )

  if (act.tampers.length) {
    container.appendChild(tamperSection(act, control, result, state, container))
  }

  container.appendChild(
    el('div', { class: 'ward-lesson' }, [
      el('div', { class: 'ward-lesson-card', 'data-kind': 'does' }, [
        el('span', { class: 'ward-lesson-label' }, ['WHAT THIS ESTABLISHES']),
        el('p', {}, [act.establishes]),
      ]),
      el('div', { class: 'ward-lesson-card', 'data-kind': 'does-not' }, [
        el('span', { class: 'ward-lesson-label' }, ['WHAT IT DOES NOT']),
        el('p', {}, [act.doesNotEstablish]),
      ]),
    ]),
  )

  if (raw) container.appendChild(raw)
}

function tamperSection(
  act: Act,
  active: TamperControl | null,
  result: VerifyResult,
  state: State,
  container: HTMLElement,
): HTMLElement {
  const buttons: Node[] = [
    el('span', { class: 'ward-toolbar-label' }, ['BREAK IT:']),
    el('button', { type: 'button', 'aria-pressed': String(state.activeTamper === null) }, [
      'Untampered',
    ]),
  ]
  ;(buttons[1] as HTMLButtonElement).addEventListener('click', () => {
    state.activeTamper = null
    void renderAct(container, state)
  })

  for (const c of act.tampers) {
    const btn = el(
      'button',
      {
        type: 'button',
        class: c.expect === null ? 'ward-alarm-btn' : 'ward-danger',
        'aria-pressed': String(state.activeTamper === c.id),
      },
      [c.label],
    )
    btn.addEventListener('click', () => {
      state.activeTamper = c.id
      void renderAct(container, state)
    })
    buttons.push(btn)
  }

  const section = el('section', { class: 'ward-tampers', 'aria-label': 'Tamper controls' }, [
    el('div', { class: 'ward-toolbar' }, buttons),
  ])

  if (active) {
    const caught = !result.ok
    const codes = [...new Set(result.findings.map((f) => f.code))]
    section.appendChild(
      el(
        'div',
        {
          class: 'ward-tamper-result',
          'data-state': caught ? 'caught' : 'green',
          role: 'status',
          'aria-live': 'polite',
        },
        [
          el('p', {}, [
            el('span', { class: 'ward-tamper-code' }, [
              caught
                ? `CAUGHT — ${codes.map((c) => `${c} (${failureName(c)})`).join(', ')}`
                : 'NOT CAUGHT — every check still passes',
            ]),
          ]),
          el('p', {}, [active.lesson]),
        ],
      ),
    )
  }

  return section
}

async function rawSection(t: Transcript): Promise<HTMLElement> {
  const first = t.segments[0]
  const lines: string[] = []

  if (first) {
    const e = first.envelope
    lines.push('enc() breakdown for leaf_0 — the exact bytes that are hashed')
    lines.push('')
    const parts: [string, string][] = [
      ['enc("cw/v1/leaf")', toHex(enc('cw/v1/leaf'))],
      ['uint32be(v)', e.v.toString(16).padStart(8, '0')],
      ['enc(session)', `${toHex(enc(e.session)).slice(0, 24)}…`],
      ['uint32be(seq)', e.seq.toString(16).padStart(8, '0')],
      ['enc(role)', toHex(enc(e.role))],
      ['enc(tool ?? "")', toHex(enc(e.tool ?? ''))],
      ['enc(body)', `${toHex(enc(e.body)).slice(0, 24)}… (${enc(e.body).length - 4} bytes)`],
    ]
    for (const [label, hex] of parts) lines.push(`  ${label.padEnd(20)} ${hex}`)
    lines.push('')
    lines.push(`  SHA-256 of the above = ${await leafHashHex(e)}`)
    lines.push('')
    lines.push('Note the uint32 length prefix on every string. That is what makes the encoding')
    lines.push('unambiguous: there is no syntax for two implementations to disagree about.')
  }

  const raw = JSON.stringify(t, null, 2)

  return panel('FULL LAB — RAW SEALED TRANSCRIPT', null, [
    el(
      'div',
      {
        class: 'ward-scroll',
        tabindex: '0',
        role: 'group',
        'aria-label': 'Encoding breakdown',
      },
      [el('pre', { class: 'ward-raw' }, [lines.join('\n')])],
    ),
    el('p', { class: 'ward-note' }, [
      'The full sealed transcript below is the exact JSON committed under /fixtures and read by ' +
        'verification/verify.py, which recomputes every value from the spec without importing ' +
        'any of this page’s code.',
    ]),
    el(
      'div',
      {
        class: 'ward-scroll',
        tabindex: '0',
        role: 'group',
        'aria-label': 'Raw sealed transcript',
      },
      [el('pre', { class: 'ward-raw' }, [raw])],
    ),
  ])
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

export interface MountedLab {
  /** Switch the depth to Full lab, if it is not there yet, and wait until the act is drawn. */
  readonly showFullLab: () => Promise<void>
}

export async function mount(root: HTMLElement): Promise<MountedLab> {
  const acts = await buildActs()
  const state: State = {
    acts,
    actIndex: 0,
    mode: 'demo',
    activeTamper: null,
    renderVersion: 0,
  }

  root.appendChild(hero())
  root.appendChild(disclosure())
  root.appendChild(threeQuestions())

  const tabId = (a: Act) => `act-tab-${a.id}`
  const actPanel = el('section', {
    id: 'act-panel',
    class: 'ward-act-panel',
    role: 'tabpanel',
    'aria-labelledby': tabId(acts[0] as Act),
  })

  // Depth toggle.
  const modeButtons: HTMLButtonElement[] = []
  const modeBar = el('div', { class: 'ward-toolbar' }, [
    el('span', { class: 'ward-toolbar-label' }, ['DEPTH:']),
  ])
  let drawn: Promise<void> = Promise.resolve()
  const setMode = (mode: Mode): Promise<void> => {
    state.mode = mode
    for (const b of modeButtons) b.setAttribute('aria-pressed', String(b.id === `mode-${mode}`))
    drawn = renderAct(actPanel, state)
    return drawn
  }
  for (const [mode, label] of [
    ['demo', 'Demo'],
    ['lab', 'Full lab'],
  ] as const) {
    const btn = el(
      'button',
      { type: 'button', id: `mode-${mode}`, 'aria-pressed': String(state.mode === mode) },
      [label],
    )
    btn.addEventListener('click', () => void setMode(mode))
    modeButtons.push(btn)
    modeBar.appendChild(btn)
  }
  root.appendChild(modeBar)

  // The exhibit strip: one tab per act, numbered with the act's own label
  // (01 to 07, then 08a and 08b). The number is aria-hidden, so each tab is
  // named by the act's title alone; data-act carries the label for scripts.
  const actTabs: HTMLButtonElement[] = []
  const strip = el('div', { class: 'exhibit-strip', role: 'tablist', 'aria-label': 'Acts' })
  const selectAct = (i: number): Promise<void> => {
    state.actIndex = i
    state.activeTamper = null
    actTabs.forEach((t, j) => {
      t.setAttribute('aria-selected', String(j === i))
      t.setAttribute('tabindex', j === i ? '0' : '-1')
    })
    actPanel.setAttribute('aria-labelledby', tabId(acts[i] as Act))
    return renderAct(actPanel, state)
  }
  acts.forEach((a, i) => {
    const tab = el(
      'button',
      {
        type: 'button',
        role: 'tab',
        id: tabId(a),
        class: 'exhibit-strip-item',
        'aria-selected': String(i === 0),
        'aria-controls': 'act-panel',
        tabindex: i === 0 ? '0' : '-1',
        'data-act': a.label,
      },
      [
        el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true' }, [
          a.label.replace(/^(\d)(?!\d)/, '0$1'),
        ]),
        ' ',
        a.title,
      ],
    )
    // A click shows the act and brings the panel's top to the top of the
    // window, once the act has rendered, so its height is final.
    tab.addEventListener('click', () => {
      void selectAct(i).then(() => actPanel.scrollIntoView({ block: 'start' }))
    })
    tab.addEventListener('keydown', (e) => {
      const last = acts.length - 1
      const next =
        e.key === 'ArrowRight'
          ? (i + 1) % acts.length
          : e.key === 'ArrowLeft'
            ? (i + last) % acts.length
            : e.key === 'Home'
              ? 0
              : e.key === 'End'
                ? last
                : null
      if (next === null) return
      e.preventDefault()
      ;(actTabs[next] as HTMLButtonElement).focus()
      void selectAct(next)
    })
    actTabs.push(tab)
    strip.appendChild(tab)
  })
  root.appendChild(strip)
  // A link, not a tab: the Challenge is not an act, and it stays on the page below them.
  root.appendChild(
    el('nav', { class: 'exhibit-strip', 'aria-label': 'Challenge' }, [
      el('ol', { role: 'list' }, [
        el('li', {}, [
          el('a', { class: 'exhibit-strip-item', href: '#challenge' }, [
            el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true' }, ['09']),
            ' ',
            'Challenge',
          ]),
        ]),
      ]),
    ]),
  )
  root.appendChild(actPanel)
  root.appendChild(sourcesNote())

  await renderAct(actPanel, state)

  return {
    showFullLab: () => (state.mode === 'lab' ? drawn : setMode('lab')),
  }
}
