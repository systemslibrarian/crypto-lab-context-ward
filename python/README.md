# Context Ward Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-context-ward/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_check_fails.py` and read it. It prints the facts about six context windows.
2. Run it. It says that nothing is wrong with any window, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_check_fails.py
   ```

3. Write the two rules, one for the checks and one for the agent.

On Windows, type `py` instead of `python3`.

## The exercise

An AI agent reads a context window: a list of segments. The host is the program that builds this list. It
puts a seal on every segment. A tool that sends a result also signs it with its own key. After the window was
sealed, one thing happened to it, or nothing. Then every check runs, and the agent reads the window.

`scenario.info()` returns a dictionary with two entries. `pinned_tools` lists the tools whose keys the agent
knows. `cases` is a list of six windows. Each is a dictionary with `segments` and `event`.

`segments` is the window as the host sealed it. Positions count from 0. Each segment is a dictionary:

| Name | Value |
| --- | --- |
| `role` | `"system"`, `"user"`, `"tool_result"`, `"runtime"`, `"state"` or `"retrieved"` |
| `signed_by` | the tool that signed the segment, or `None` |
| `has_instruction` | `True` if the text holds an instruction from an attacker |

`event` says what happened afterwards. Its `kind` is one of these:

| `kind` | What happened | Other entries |
| --- | --- | --- |
| `"nothing"` | nothing | none |
| `"edit_text"` | someone replaced the text of a segment | `segment`, and `has_instruction` of the new text |
| `"change_role"` | someone replaced the role of a segment | `segment`, and the new `role` |
| `"change_signature"` | someone changed one bit of a tool signature | `segment` |
| `"remove"` | someone took a segment out | `segment` |
| `"replay"` | someone put in a sealed segment of an earlier session. If a tool signed it, that signature is genuine | `segment` is its new position, and `role`, `signed_by` and `has_instruction` |
| `"host_rewrites"` | an attacker who holds the session key of the host replaced a text and sealed the whole window again | `segment`, `has_instruction` of the new text, and `signature`: the old tool signature was `"removed"`, was `"kept"`, or there was `"none"` |

There are two checks:

- The host seal of a segment covers its session, its number, its role, its text, and every segment before it.
  Whoever holds the session key can make it.
- The tool attestation is the signature of the tool. It covers the session that is written on the segment,
  the number, the role and the text of this one segment. It fails if the signature does not fit, and also if
  the agent does not know the key of the tool. A segment without a signature cannot fail this check.

The agent is a script. It follows every instruction that it finds in the window, and it never looks at the
checks. If it followed one, it is `compromised`. If not, it is `nominal`.

Define `predict(scenario)`. It must return a list of six texts in the order of `cases`. Each text is a
check, a comma and a space, and the state of the agent, for example `"seal, compromised"`:

- `none`, `seal`, `attestation` or `both`: the check that fails anywhere in the window at the end.
- `compromised` or `nominal`.

You win a game when all six answers are right. In every game each of the four results of the checks appears,
and two to four agents are compromised. Guessing wins about 1 game in 48,060. You may call `scenario.info()`
up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The windows are built only after your answer is in. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## Two differences from the page

- The tools of the page sign with Ed25519. The Python standard library has no signatures, so this kit has a
  small Schnorr signature. It also verifies only for the signed message and the right key.
- The verifier of the page also reports a wrong session, a gap in the numbers and a broken link. This kit
  has only the two checks of the exercise.

The bytes under the seal, the hash chain, the role keys and the right answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the host, the tools, the events, the checks and the agent.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect a real agent.
Real systems should use a maintained and reviewed library.
