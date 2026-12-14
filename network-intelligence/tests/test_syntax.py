"""Lexer and command layer: quoting, wraps, context, v7 shorthand."""

import unittest

from . import EXAMPLES  # noqa: F401  (sets up the import path)
from mni.model import DiagnosticLog
from mni.parser.commands import CommandParser
from mni.parser.lexer import Lexer


def commands(text):
    log = DiagnosticLog()
    return CommandParser(log).parse(Lexer(text, log).statements()), [d.code for d in log.items]


def one(text):
    result, codes = commands(text)
    assert len(result) == 1, (result, codes)
    return result[0], codes


def values(command):
    return {k: v.text for k, v in command.properties.items()}


class Wrapping(unittest.TestCase):
    def test_wrap_between_properties_after_equals_and_inside_quotes(self):
        command, codes = one(
            '/ip firewall filter\nadd chain=input \\\n    connection-state=\\\n    established,related comment="one t\\\n    wo\\_x"\n'
        )
        self.assertEqual(
            values(command), {"chain": "input", "connection-state": "established,related", "comment": "one two x"}
        )
        self.assertEqual((command.origin.line, command.origin.end_line), (2, 5))
        self.assertEqual(codes, [])

    def test_wrap_without_space_before_next_property(self):
        command, _ = one("/ip address add address=10.0.0.1/24\\\n  interface=ether1\n")
        self.assertEqual(values(command), {"address": "10.0.0.1/24", "interface": "ether1"})

    def test_truncated_wrap_does_not_eat_next_section(self):
        result, codes = commands("/ip address\nadd address=\\\n/ip route\nadd gateway=10.0.0.1\n")
        self.assertEqual([c.menu for c in result], [("ip", "address"), ("ip", "route")])
        self.assertTrue(result[0].damaged)
        self.assertFalse(result[1].damaged)
        self.assertEqual(codes, ["truncated"])

    def test_wrapped_value_survives_earlier_damage_in_same_statement(self):
        command, _ = one("/ip address add ] address=\\\n    10.0.0.1/24\n")
        self.assertEqual(values(command), {"address": "10.0.0.1/24"})


class Quoting(unittest.TestCase):
    def test_escapes(self):
        command, _ = one(r'/x add comment="a\"b\\c\$d\r\ne;f=g # h"')
        self.assertEqual(values(command)["comment"], 'a"b\\c$d\r\ne;f=g # h')
        self.assertFalse(command.properties["comment"].dynamic)

    def test_hex_bytes_form_utf8(self):
        self.assertEqual(values(one(r'/x add comment="\C5\A1kola"')[0])["comment"], "škola")

    def test_unterminated_quote_is_contained(self):
        result, codes = commands('/x\nadd a=1 b="oops\nadd a=2\n')
        self.assertEqual([values(c)["a"] for c in result], ["1", "2"])
        self.assertEqual([c.damaged for c in result], [True, False])
        self.assertEqual(codes, ["unterminated-string"])

    def test_variables_are_marked_dynamic(self):
        command, _ = one('/x add a=$b c="x$y" d=[/foo] e=plain')
        self.assertEqual([v.dynamic for v in command.properties.values()], [True, True, True, False])

    def test_value_may_contain_equals(self):
        self.assertEqual(values(one("/x add key=abc== b=1")[0]), {"key": "abc==", "b": "1"})


class Menus(unittest.TestCase):
    def test_path_styles_are_equivalent(self):
        for text in (
            "/ip address\nadd a=1",
            "/ip/address\nadd a=1",
            "/ip address add a=1",
            "/ip/address/add a=1",
            "/ip\naddress add a=1",
            "ip address add a=1",
        ):
            with self.subTest(text):
                command, codes = one(text)
                self.assertEqual((command.menu, command.verb, codes), (("ip", "address"), "add", []))

    def test_one_line_command_keeps_the_context(self):
        result, _ = commands("/ip address\n/ip route add a=1\nadd a=2\n")
        self.assertEqual([c.menu for c in result], [("ip", "route"), ("ip", "address")])

    def test_garbage_does_not_change_the_context(self):
        result, codes = commands("/ip address\nsome garbage words\n%%%\nadd a=1\n")
        self.assertEqual(result[0].menu, ("ip", "address"))
        self.assertEqual(codes, ["unrecognized", "unrecognized"])

    def test_semicolons_separate_commands(self):
        self.assertEqual(len(commands("/ip address; add a=1; add a=2")[0]), 2)

    def test_command_before_any_menu(self):
        self.assertEqual(commands("add a=1\n"), ([], ["no-menu"]))

    def test_script_block_is_skipped_as_a_whole(self):
        result, codes = commands('/ip address\n:if (true) do={\n  add a="}"\n  add a=2\n}\nadd a=3\n')
        self.assertEqual([values(c) for c in result], [{"a": "3"}])
        self.assertEqual(codes, ["script"])


class Properties(unittest.TestCase):
    def test_v7_group_shorthand(self):
        command, _ = one(
            "/routing bgp connection add as=1 local.address=10.0.0.1 .role=ebgp name=x remote.address=10.0.0.2 .as=2"
        )
        self.assertEqual(
            list(values(command)), ["as", "local.address", "local.role", "name", "remote.address", "remote.as"]
        )

    def test_flags_and_targets(self):
        command, _ = one("/ip route add blackhole dst-address=10.0.0.0/8")
        self.assertEqual(values(command), {"blackhole": "yes", "dst-address": "10.0.0.0/8"})
        command, _ = one("/ip service set telnet disabled=yes")
        self.assertEqual((command.target[0].value.text, values(command)), ("telnet", {"disabled": "yes"}))

    def test_duplicate_property_is_reported(self):
        command, codes = one("/x add a=1 a=2")
        self.assertEqual((values(command), codes), ({"a": "2"}, ["duplicate-property"]))

    def test_notes_attach_to_the_next_item_only(self):
        result, _ = commands("/ip address\n# ether2 not ready\nadd a=1\nadd a=2\n")
        self.assertEqual([c.notes for c in result], [("ether2 not ready",), ()])
