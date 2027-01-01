"""Small, offline stage runner. Exit status 0 means all selected checks passed."""
import sys

if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10+ is required")
import argparse
import unittest
from checks import Lab


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', nargs='?', default='0',
                        choices=[str(i) for i in range(13)] + ['all', 'demo'])
    parser.add_argument('--through', action='store_true', help="include earlier stages")
    args = parser.parse_args()
    if args.through and not args.stage.isdecimal():
        parser.error('--through needs a stage number')
    names = unittest.defaultTestLoader.getTestCaseNames(Lab)
    if args.stage == 'all':
        selected = names
    elif args.stage == 'demo':
        selected = [n for n in names if n.startswith('test_demo_')]
    else:
        k = int(args.stage)
        stages = range(k+1) if args.through else [k]
        selected = [n for n in names if n.startswith(tuple(f'test_{i:02}_' for i in stages))]
    suite = unittest.TestSuite(Lab(n) for n in selected)
    from autograder import run
    return run(suite)


if __name__ == '__main__':
    sys.exit(main())
