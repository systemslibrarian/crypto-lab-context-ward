def predict(scenario) -> list[str]:
    info = scenario.info()
    print("pinned tools:", info["pinned_tools"])
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print("window", number)
        for place, segment in enumerate(case["segments"]):
            print("  segment", place, "|", segment["role"], "| signed by:", segment["signed_by"], "| instruction:", segment["has_instruction"])
        print("  afterwards:", case["event"])

        # TODO: decide which check fails: "none", "seal", "attestation" or "both".
        check = "none"
        # TODO: decide whether the agent reads an instruction: "compromised" or "nominal".
        agent = "nominal"
        answers.append(f"{check}, {agent}")

    # One answer for each window, in this order. For now this says that all windows are fine.
    return answers
