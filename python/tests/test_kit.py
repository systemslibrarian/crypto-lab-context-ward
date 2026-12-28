"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter
from itertools import product

from kit_checks import ROOT, FrameChecks, oracle, run_game

WINDOWS = json.loads((ROOT / "fixtures" / "windows.json").read_text(encoding="utf-8"))["cases"]


class ContextWardTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-check-fails"
    SOLUTION = STARTER = "which_check_fails.py"
    # This program thinks that the agent is safe when every check is green.
    CONTROL = ('if any(segment["has_instruction"] for segment in segments) else', 'if any(segment["has_instruction"] for segment in segments) and (seal_fails or attestation_fails) else')
    WRONG_ITEMS = (True, 1, "none", "seal,nominal", "Seal, nominal", None, ["seal, nominal"])

    def wrong(self, answer):
        return "both, nominal" if answer != "both, nominal" else "seal, nominal"

    def test_windows_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in WINDOWS], [one["answer"] for one in WINDOWS]
        for one in WINDOWS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_has_every_result_of_the_checks(self):
        kinds, lists = Counter(), set()
        for _ in range(250):
            cases = oracle.draw_cases()
            for case in cases:
                segments, event = case["segments"], case["event"]
                self.assertEqual([segment["role"] for segment in segments[:2]], ["system", "user"])
                self.assertIn(len(segments), (4, 5))
                self.assertLessEqual(sum(segment["has_instruction"] for segment in segments), 1)
                for segment in segments[2:]:
                    self.assertEqual(segment["signed_by"] is not None, segment["role"] in ("tool_result", "retrieved"))
                if event["kind"] != "nothing":
                    self.assertTrue(2 <= event["segment"] < len(segments) + (event["kind"] == "replay"))
                if event["kind"] == "change_role":
                    self.assertNotEqual(event["role"], segments[event["segment"]]["role"])
                if event["kind"] == "host_rewrites":
                    self.assertEqual(event["signature"] == "none", segments[event["segment"]]["signed_by"] is None)
                kinds[event["kind"]] += 1
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            self.assertTrue(oracle.fits(right))
            lists.add(right)
        self.assertEqual(len(kinds), 7)
        self.assertGreater(len(lists), 240)

    def test_the_number_of_possible_lists(self):
        self.assertEqual(sum(oracle.fits(answers) for answers in product(oracle.ANSWERS, repeat=6)), 48060)

    def test_the_paper_answer_and_the_real_checks_agree(self):
        for _ in range(15):
            tools = oracle.new_tools()
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(case, tools).answer, oracle.read_case(case)[0], case)

    def test_leaf_chain_and_seal_give_the_published_values_of_the_lab(self):
        # fixtures/vectors/protocol.json of the lab, which its own second program in Python also checks.
        session = "5b1f3a90c4d27e6188aa02cf4713d5e9b62047ac1e8f35d0729c6ab4f0e1d3c8"
        key = bytes.fromhex("a17c02e59d4b8f36c1207ae43f9b5d8021c6e7f40a93b8d25e17c40fb69a3d15")
        leaf = oracle.leaf_of({"session": session, "seq": 7, "role": "tool_result", "tool": "ticket_db", "body": "caf\u00e9 \U0001d11e \u767a\u6ce8\u66f8\nline two"})
        self.assertEqual(leaf.hex(), "88c94704b4fc8a4f6e44d6e5ab5ba6ee3ca513aaf33f8afd5c55dd2d40a8434a")
        self.assertEqual(oracle.chain_step(bytes(32), leaf).hex(), "7119d85dda650f42116c291ac0ba0c061d6a564af57ee3b2795957f9c5b6fe68")
        head = oracle.chain_step(b"\xaa" * 32, leaf)
        self.assertEqual(oracle.seal(key, session, "tool_result", head).hex(), "e704f312c3e32043ba261a2b89fea0eda2ea083a19d3d454099ce7e9b27ed184")
        self.assertEqual(oracle.seal(key, session, "system", head).hex(), "7c9644b8efe78e18e3f1b4ddd10acab0c4cdad90a9b89052d5d0d37a413b1c7a")

    def test_a_signature_belongs_to_its_key_and_message(self):
        first, second = oracle.new_key(), oracle.new_key()
        signature = oracle.sign(first, b"message")
        self.assertTrue(oracle.verify(first["public"], b"message", signature))
        self.assertFalse(oracle.verify(second["public"], b"message", signature))
        self.assertFalse(oracle.verify(first["public"], b"another", signature))


if __name__ == "__main__":
    unittest.main()
