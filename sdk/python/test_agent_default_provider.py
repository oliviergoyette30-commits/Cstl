#!/usr/bin/env python3
"""VoidguardAgent sans modele par defaut (2026-12-05).

Avant, `VoidguardAgent("nom")` cherchait un serveur Ollama (provider "hermes") et
echouait sans lui, alors que la couche de controle n'a pas besoin de modele.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))


def test_default_agent_needs_no_model(monkeypatch, tmp_path):
    import voidguard_llm_agent as m
    monkeypatch.setenv("HOME", str(tmp_path))
    # Un Ollama absent ne doit plus compter : on interdit meme de le chercher.
    monkeypatch.setattr(m.HermesAgentBrain, "from_env",
                        classmethod(lambda cls: pytest.fail("Ollama ne doit pas etre cherche")))
    agent = m.VoidguardAgent("agent_sans_modele")
    assert agent.llm is None
    assert len(agent.pub_key) == 64


def test_model_methods_say_clearly_that_a_model_is_needed(monkeypatch, tmp_path):
    import voidguard_llm_agent as m
    monkeypatch.setenv("HOME", str(tmp_path))
    agent = m.VoidguardAgent("agent_sans_modele")
    with pytest.raises(RuntimeError, match="tell\\(\\) a besoin d'un modele"):
        agent.tell("server", "voidguard")
    with pytest.raises(RuntimeError, match="generate_response\\(\\) a besoin d'un modele"):
        agent.generate_response("bonjour")


def test_hermes_must_now_be_asked_for(monkeypatch, tmp_path):
    import voidguard_llm_agent as m
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(m.HermesAgentBrain, "from_env", classmethod(lambda cls: None))
    with pytest.raises(ImportError, match="Hermes unavailable"):
        m.VoidguardAgent("agent_hermes", "hermes")
