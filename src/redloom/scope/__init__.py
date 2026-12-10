"""Scope file loading, validation and matching."""

from redloom.scope.loader import Scope, ScopeError, load_scope
from redloom.scope.matcher import Decision, EntryError, Rule, ScopeMatcher, compile_entry
from redloom.scope.urls import Host, ParsedUrl, UrlRejected, parse_host, parse_ip, parse_url

__all__ = [
    "Decision",
    "EntryError",
    "Host",
    "ParsedUrl",
    "Rule",
    "Scope",
    "ScopeError",
    "ScopeMatcher",
    "UrlRejected",
    "compile_entry",
    "load_scope",
    "parse_host",
    "parse_ip",
    "parse_url",
]
