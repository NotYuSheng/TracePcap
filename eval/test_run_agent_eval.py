#!/usr/bin/env python3
"""Scoring tests for run_agent_eval.py (#624). No stack needed: python3 eval/test_run_agent_eval.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_agent_eval as a  # noqa: E402


KEY = {
    "victim": {"ip": "10.8.15.133", "mac": "00:1c:bf:03:54:82", "hostname": "DESKTOP-H8ALZBV.example.com"},
    "user": {"account": "plucero"},
    "malware": {"family": "WarmCookie"},
    "c2": [{"ip": "72.5.43.29"}],
}


class KeyFacts(unittest.TestCase):
    def test_the_values_a_story_should_name(self):
        f = a.key_facts(KEY)
        self.assertEqual(f["victim.ip"], ["10.8.15.133"])
        self.assertEqual(f["c2.ip"], ["72.5.43.29"])
        self.assertEqual(f["malware.family"], ["WarmCookie"])

    def test_an_attack_case_names_both_hosts(self):
        f = a.key_facts({"lateral_movement": [{"client": "172.16.66.1", "server": "172.16.66.36"}]})
        self.assertEqual(f, {"lateral_movement.hosts": ["172.16.66.1", "172.16.66.36"]})


class Named(unittest.TestCase):
    def test_an_address_is_whole(self):
        self.assertTrue(a.named("10.8.15.133", "beacons from 10.8.15.133 to the C2"))
        self.assertFalse(a.named("10.8.15.13", "beacons from 10.8.15.133"))

    def test_a_mac_in_any_separator(self):
        self.assertTrue(a.named("00:1c:bf:03:54:82", "MAC 00-1C-BF-03-54-82"))

    def test_a_hostname_by_its_label_and_a_word_whole(self):
        self.assertTrue(a.named("DESKTOP-H8ALZBV.example.com", "the host desktop-h8alzbv signed in"))
        self.assertTrue(a.named("WarmCookie", "a WarmCookie backdoor"))
        self.assertFalse(a.named("plucero", "pluceros"))


class Scoring(unittest.TestCase):
    STORY = {
        "headline": "WarmCookie on DESKTOP-H8ALZBV beacons to 72.5.43.29",
        "narrative": [{"title": "Who", "lede": "10.8.15.133 is the victim", "content": "Also 203.0.113.9.", "keyFacts": []}],
        "agentSteps": [
            {"tool": "find_conversations", "arguments": '{"ip":"10.8.15.133"}', "status": "DONE", "summary": "12 conversations, most to 72.5.43.29"},
            {"tool": "dns_lookups", "arguments": "{}", "status": "FAILED", "summary": "error"},
            {"tool": "get_host", "arguments": '{"ip":"72.5.43.29"}', "status": "DONE", "summary": "72.5.43.29: external"},
        ],
        "agentHypotheses": [{"hypothesis": "C2", "status": "SUPPORTED", "evidence": ""}],
        "agentStopped": None,
    }

    def test_facts_made_up_addresses_and_tools(self):
        known = {"10.8.15.133", "72.5.43.29"}
        r = a.score_run(self.STORY, a.key_facts(KEY), known, 61)
        self.assertEqual(r["named"], 4)  # ip, hostname, family, c2; the MAC and the account are missed
        self.assertEqual(r["facts"]["user.account"]["missed"], ["plucero"])
        self.assertEqual(r["made_up"], ["203.0.113.9"])
        self.assertEqual(r["tools"]["find_conversations"], {"calls": 1, "failed": 0, "surfaced": 1})
        self.assertEqual(r["tools"]["dns_lookups"]["failed"], 1)
        # get_host was asked about the C2: naming it back isn't surfacing it
        self.assertEqual(r["tools"]["get_host"]["surfaced"], 0)

    def test_a_network_isnt_an_address(self):
        self.assertEqual(a.made_up("the victim on 10.8.15.0/24 and 10.8.15.9.", {"10.8.15.9"}), [])

    def test_the_strrat_capture_is_never_run(self):
        self.assertIn("2024-07-30-strrat", a.NEVER_RUN)


if __name__ == "__main__":
    unittest.main()
