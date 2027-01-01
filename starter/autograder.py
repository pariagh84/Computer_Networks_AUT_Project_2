"""Public practice score. Run python autograder.py from starter/."""
from collections import Counter
import sys
import unittest

STAGES = (
    "setup", "handshake", "in-order data", "reassembly", "send / ACK",
    "flow control", "passive close", "active close", "timer", "RTT / RTO",
    "IPv4", "forwarding", "NAT", "integration"
)


def stage(name):
    index = name.split("_")[1]
    return 13 if index == "demo" else int(index)


class Results(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = Counter()

    def addSuccess(self, test):
        self.passed[stage(test._testMethodName)] += 1
        super().addSuccess(test)


def run(tests):
    cases = list(tests)
    counts = Counter(stage(t._testMethodName) for t in cases)
    result = unittest.TextTestRunner(verbosity=2, resultclass=Results,
                                     stream=sys.stdout).run(unittest.TestSuite(cases))
    print("\nStage  Topic               Passed   Points (public)")
    total = sum(counts.values()) - counts[0]
    passed = sum(result.passed.values()) - result.passed[0]
    for i, topic in enumerate(STAGES):
        if not counts[i]:
            continue
        score = ("ungraded" if not i else
                 f"{100*result.passed[i]/41:.2f} / {100*counts[i]/41:.2f}")
        print(f"{'DEMO' if i == 13 else str(i).zfill(2):5}  {topic:19} "
              f"{result.passed[i]}/{counts[i]}      {score}")
    if total == 41 and counts[0] == 3:
        print(f"Scored tests: {passed}/41")
        print(f"Public score: {100 * passed / 41:.2f}/100")
        print(f"Public contribution: {40 * passed / 41:.2f}/40")
        print("Hidden tests and individual assessment are not included.")
    elif total:
        print(f"Selected tests only: {passed}/{total}. Run python check.py all for a score.")
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    from checks import Lab
    sys.exit(run(unittest.defaultTestLoader.loadTestsFromTestCase(Lab)))
