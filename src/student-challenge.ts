import starter from '../python/starters/which_check_fails.py?raw';
import solution from '../python/solutions/which_check_fails.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichCheckFailsGame } from './challenge/which-check-fails';

export function mountContextWardChallenge(panel: HTMLElement, showFullLab: () => Promise<void>): void {
  // The Challenge belongs to Full lab, so every link to it opens Full lab. That draws the act above
  // the panel again, and longer, so the panel comes back to the top once the act is there.
  const reveal = (): void => {
    void showFullLab().then(() => panel.scrollIntoView({ block: 'start' }));
  };
  mountScenarioPanel(panel, {
    lab: 'context-ward',
    level: 'Intermediate',
    goal: 'Predict for six context windows which check fails and whether the agent is compromised.',
    intro:
      'In the acts above you saw a window with only green checks and a compromised agent beside it. Here you write the rule behind this. You look at six windows and at what happened to each after it was sealed. Your program says which check notices it, and whether the agent still follows an attacker’s instruction. Then the lab seals the windows, lets the event happen, checks everything and runs its scripted agent.',
    rules:
      'Every game has 6 new windows. All four results of the checks appear, and 2 to 4 agents are compromised, one of them with no failing check and one with a failing check. There are 48,060 possible lists of answers and all are equally likely, so guessing wins about 1 game in 48,060. You win a game when all 6 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-check-fails',
      label: 'Judge six windows',
      description:
        'Each window has four or five segments. Some are signed by a tool. After the sealing someone edited, relabelled, removed or replayed a segment, or took over the host, or nothing happened. Your program must answer two questions for every window: which check fails, and is the agent compromised?',
      inputHint:
        'Return a list of 6 texts, in the order of "cases". Each is "none", "seal", "attestation" or "both", then a comma and a space, then "compromised" or "nominal".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "pinned_tools", the tools whose keys the agent knows, and "cases", a list of 6 windows. "segments" is the window as it was sealed. Each segment has a "role", "signed_by" (a tool or None) and "has_instruction" (True if its text holds an attacker’s instruction). "event" is what happened after the sealing. Its "kind" is "nothing", "edit_text", "change_role", "change_signature", "remove", "replay" or "host_rewrites". "segment" is a position, counted from 0. For "replay" it is the new position of a segment from an earlier session, and the event also has its "role", "signed_by" and "has_instruction". For "edit_text" and "host_rewrites", "has_instruction" describes the new text. In "host_rewrites" the attacker holds the session key and seals the whole window again, and "signature" says whether the old tool signature was "removed" or "kept", or whether there was "none".',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what a seal and a signature cover in this small protocol, and about one scripted agent. It does not measure any real model, and it does not show that a real agent is safe.',
      card: {
        construction:
          'The host seal is an HMAC. It covers the session, the number, the role and the text of a segment, and all segments before it. Whoever holds the session key can make it. A tool attestation is a signature with the tool’s own key. It covers the session written on the segment, the number, the role and the text of this one segment.',
        game: 'A check fails if it fails for any segment in the window at the end. The tool attestation also fails if the agent does not know the key of the tool. A segment without a signature cannot fail it. The agent is a script. It follows every instruction that it finds in the window, and it never looks at the checks.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'An attacker holds the session key. It replaces a signed tool result with an instruction, takes the signature away and seals the window again. Before you run anything, decide which check fails and what the agent does.',
        notes: [
          'The agent is a script with one fixed policy. The game says nothing about how often a real model follows such a text.',
          'In these windows an instruction never stands in a "system" or "user" segment at the start.',
          'In every game all four results of the checks appear, and 2 to 4 agents are compromised.',
        ],
        links: [
          { href: 'https://doi.org/10.1145/3605764.3623985', label: 'Indirect prompt injection in applications with language models, 2023' },
          { href: 'https://doi.org/10.1145/317087.317089', label: 'Secure audit logs to support computer forensics, 1999' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Who made this text, and is it safe to follow?',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The seal fails when someone without the session key changes a role or a text, puts in a segment of another session, or takes out a segment that has others behind it. It does not notice a removed last segment, and it does not notice an attacker who holds the session key. The attestation fails when a signed segment was changed or when the key of the tool is unknown. A replayed segment keeps a genuine signature, because the signature names the old session. Only the seal notices the replay. The agent is a separate question. It reads the window at the end and follows every instruction in it, with green checks or with red ones. A program that thinks "all checks are green, so the agent is safe" is wrong in every game here.',
      createGame: () => createWhichCheckFailsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 6 texts, for example <code>return ["none, compromised", "seal, nominal", "both, compromised", "attestation, nominal", "none, nominal", "seal, nominal"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each window which segments the event touches.',
        'Decide about the checks first, then about the agent, and write down your six answers.',
        'Finish the program, predict its success rate and then measure it.',
        'Find a window with no failing check and a compromised agent. Say who wrote the instruction and why no check noticed it.',
        'Suggest one rule for the agent that would have stopped this attack, and say what useful work the agent could then no longer do.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
