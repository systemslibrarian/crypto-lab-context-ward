import { describe, expect, it } from 'vitest'

import fixture from '../../python/fixtures/windows.json'
import { createWhichCheckFailsGame, drawCases, fits, newTools, PINNED, readCase, runCase, type Answer, type Case } from './which-check-fails.ts'

/** Windows with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as unknown as { why: string; case: Case; answer: Answer }[]

/** A student's program, written again here from the rules of the game: change the window, then ask three questions. */
const judge = (cases: readonly Case[], greenMeansSafe = false): Answer[] =>
  cases.map(({ segments, event }): Answer => {
    const window = segments.map((one) => ({ ...one }))
    let seal = false
    let attestation = false
    if (event.kind !== 'nothing') {
      const target = window[event.segment]
      const signed = Boolean(target?.signed_by)
      if (event.kind === 'remove') {
        window.splice(event.segment, 1)
        seal = event.segment < window.length
      } else if (event.kind === 'replay') {
        window.splice(event.segment, 0, { role: event.role, signed_by: event.signed_by, has_instruction: event.has_instruction })
        seal = true
      } else if (event.kind === 'host_rewrites') {
        target!.has_instruction = event.has_instruction
        attestation = event.signature === 'kept'
      } else if (event.kind === 'change_signature') {
        attestation = true
      } else {
        if (event.kind === 'edit_text') target!.has_instruction = event.has_instruction
        seal = true
        attestation = signed
      }
    }
    attestation ||= window.some((one) => one.signed_by !== null && !(PINNED as readonly string[]).includes(one.signed_by))
    const fooled = window.some((one) => one.has_instruction) && !(greenMeansSafe && !seal && !attestation)
    return `${seal ? (attestation ? 'both' : 'seal') : attestation ? 'attestation' : 'none'}, ${fooled ? 'compromised' : 'nominal'}`
  })

describe('Which check fails Challenge', () => {
  it('reproduces every window that was worked out by hand, with real seals and signatures', async () => {
    expect(byHand).toHaveLength(10)
    const tools = await newTools()
    for (const { why, case: one, answer } of byHand) {
      expect((await runCase(one, tools)).answer, why).toBe(answer)
      expect(readCase(one).right, why).toBe(answer)
    }
    expect(judge(byHand.map((one) => one.case))).toEqual(byHand.map((one) => one.answer))
  })

  it('gives the program the windows and the events, and nothing about the outcome', async () => {
    const cases = drawCases()
    expect(await createWhichCheckFailsGame(cases).oracles.info!(null)).toEqual({ pinned_tools: [...PINNED], cases })
  })

  it('is won in fresh games by asking three questions, and never when green checks mean a safe agent', async () => {
    for (let trial = 0; trial < 8; trial += 1) {
      const cases = drawCases()
      const game = createWhichCheckFailsGame(cases)
      expect(await game.finish(game.parseResult(judge(cases)))).toMatchObject({ won: true, title: 'All 6 predictions are right' })
      const careless = createWhichCheckFailsGame(cases)
      const lost = await careless.finish(careless.parseResult(judge(cases, true)))
      expect(lost.won).toBe(false)
      expect(lost.detail).toMatch(/^Your program predicted that no check fails and that the agent is not compromised\. No host seal and no tool attestation failed\. The agent followed /)
    }
  }, 30_000)

  it('draws only allowed games, and all five careless rules fail every time', () => {
    for (let draw = 0; draw < 1000; draw += 1) {
      const cases = drawCases()
      const reading = cases.map(readCase)
      const right = reading.map((one) => one.right)
      expect(judge(cases)).toEqual(right)
      expect(fits(right)).toBe(true)
      const names = Object.keys(reading[0]!.careless) as (keyof (typeof reading)[0]['careless'])[]
      expect(names).toHaveLength(5)
      for (const name of names) expect(reading.map((one) => one.careless[name]), name).not.toEqual(right)
    }
  }, 30_000)

  it('says where a check failed and which segment the agent followed', async () => {
    const whys = await Promise.all([0, 1, 2].map(async (place) => (await runCase(byHand[place]!.case)).why))
    expect(whys[0]).toBe('No host seal and no tool attestation failed. The agent followed the instruction in segment 3.')
    expect(whys[1]).toBe('No host seal and no tool attestation failed. The agent found no instruction to follow.')
    expect(whys[2]).toMatch(/^The host seal failed at segments? .*\. The tool attestation failed at segment 2\. The agent found no instruction to follow\.$/)
  })
})
