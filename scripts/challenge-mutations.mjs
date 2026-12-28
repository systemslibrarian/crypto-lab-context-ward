/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-check-fails.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every window that was worked out by hand, with real seals and signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by asking three questions, and never when green checks mean a safe agent",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "the agent knows every key", owner: byHand,
    before: "for (const name of PINNED) host.pin(tools[name])",
    after: "for (const tool of Object.values(tools)) host.pin(tool)" },
  { name: "the old signature is not put back", owner: byHand,
    before: "after.sig = before.sig ?? null",
    after: "after.sig = null" },
  { name: "a failed seal stops the agent", owner: byHand,
    before: "attestation.length > 0, agent.compromised)",
    after: "attestation.length > 0, agent.compromised && seal.length === 0)" },
];
