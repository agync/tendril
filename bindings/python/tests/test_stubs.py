"""The type stubs name everything the compiled module exports, with the same parameters."""

import ast
import inspect
import unittest
from pathlib import Path

import tendril

STUB = Path(tendril.__file__).with_name("__init__.pyi")
# TypedDicts that describe JSON results; the module exports no such class.
RESULT_TYPES = {
    "AlsoRevoked",
    "MeetingEvent",
    "OpenedMeeting",
    "P2pTransportConfig",
    "PairMeetingResult",
}
CONTEXT = {"__enter__", "__exit__"}


def stub_definitions(body):
    return {
        node.name: node
        for node in body
        if isinstance(node, (ast.ClassDef, ast.FunctionDef))
    }


def stub_parameters(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name != "self"]


def runtime_parameters(function):
    return [name for name in inspect.signature(function).parameters if name != "self"]


def runtime_members(cls):
    return {
        name
        for name in vars(cls)
        if name in CONTEXT or not name.startswith("_")
    }


class StubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub = stub_definitions(ast.parse(STUB.read_text()).body)

    def test_module_names_match(self):
        self.assertEqual(sorted(set(self.stub) - RESULT_TYPES), sorted(tendril.__all__))

    def test_function_parameters_match(self):
        for name in tendril.__all__:
            value = getattr(tendril, name)
            if inspect.isclass(value):
                continue
            with self.subTest(function=name):
                self.assertEqual(
                    stub_parameters(self.stub[name]), runtime_parameters(value)
                )

    def test_class_members_match(self):
        for name in tendril.__all__:
            cls = getattr(tendril, name)
            if not inspect.isclass(cls) or issubclass(cls, BaseException):
                continue
            with self.subTest(cls=name):
                self.assertIn(name, self.stub)
                members = stub_definitions(self.stub[name].body)
                self.assertEqual(
                    sorted(set(members) - {"__init__"}), sorted(runtime_members(cls))
                )
                for member, node in members.items():
                    value = vars(cls).get(member)
                    if member == "__init__" or isinstance(value, property):
                        continue
                    if inspect.isgetsetdescriptor(value):
                        continue
                    with self.subTest(member=f"{name}.{member}"):
                        self.assertEqual(
                            stub_parameters(node), runtime_parameters(value)
                        )


if __name__ == "__main__":
    unittest.main()
