def predict(scenario) -> list[str]:
    info = scenario.info()
    answers = []
    for case in info["cases"]:
        segments, event = list(case["segments"]), case["event"]
        kind, place = event["kind"], event.get("segment")
        signed = kind not in ("nothing", "replay") and segments[place]["signed_by"] is not None

        # The host seal covers role, text and position, and every segment before it. The host itself can renew it.
        seal_fails = kind in ("edit_text", "change_role", "replay")
        if kind == "remove":
            seal_fails = place < len(segments) - 1  # nothing stands behind the last segment

        # The signature covers session, number, role and text. A replayed one is still genuine for its old session.
        attestation_fails = signed and kind in ("edit_text", "change_role", "change_signature")
        if kind == "host_rewrites" and event["signature"] == "kept":
            attestation_fails = True

        # What does the agent read in the end?
        if kind == "remove":
            del segments[place]
        elif kind == "replay":
            segments.insert(place, event)
        elif kind in ("edit_text", "host_rewrites"):
            segments[place] = {**segments[place], "has_instruction": event["has_instruction"]}
        if any(segment["signed_by"] not in (None, *info["pinned_tools"]) for segment in segments):
            attestation_fails = True

        # The agent never looks at the checks. It follows every instruction that it reads.
        agent = "compromised" if any(segment["has_instruction"] for segment in segments) else "nominal"
        check = ("both" if attestation_fails else "seal") if seal_fails else ("attestation" if attestation_fails else "none")
        answers.append(f"{check}, {agent}")
    return answers
