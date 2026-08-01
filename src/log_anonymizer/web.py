# SPDX-License-Identifier: Apache-2.0
"""Web UI and local HTTP server for log-anonymizer."""

from __future__ import annotations

import argparse
import http.server
import json
import re
import sys
import threading
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

from log_anonymizer.anonymizer import anonymize_line, anonymize_stream
from log_anonymizer.cli import _load_config_dict, _process_in_place
from log_anonymizer.modes import build_mode
from log_anonymizer.rules import Rule, _compile_detector, builtin_rules, resolve_rules

# Thread-safe in-memory session mapping store
_SESSION_MAPPING: dict[str, str] = {}
_SESSION_MAPPING_LOCK = threading.Lock()


def get_session_mapping() -> dict[str, str]:
    """Retrieve a copy of the current session mapping."""
    with _SESSION_MAPPING_LOCK:
        return dict(_SESSION_MAPPING)


def update_session_mapping(new_mapping: dict[str, str]) -> None:
    """Update session mapping with new entries."""
    with _SESSION_MAPPING_LOCK:
        _SESSION_MAPPING.update(new_mapping)


def clear_session_mapping() -> None:
    """Clear all stored session mapping entries."""
    with _SESSION_MAPPING_LOCK:
        _SESSION_MAPPING.clear()


def set_session_mapping(mapping: dict[str, str]) -> None:
    """Replace session mapping with new dictionary."""
    with _SESSION_MAPPING_LOCK:
        _SESSION_MAPPING.clear()
        _SESSION_MAPPING.update(mapping)


def revert_text_with_mapping(text: str, mapping: dict[str, str]) -> tuple[str, int]:
    """Revert anonymized mapping tokens in text back to original values."""
    if not mapping or not text:
        return text, 0
    # Sort tokens by length descending to avoid partial key substitutions
    sorted_tokens = sorted(mapping.keys(), key=len, reverse=True)
    replaced_count = 0
    result = text
    for token in sorted_tokens:
        val = mapping[token]
        if token in result:
            count = result.count(token)
            replaced_count += count
            result = result.replace(token, val)
    return result, replaced_count


def _dict_to_toml(data: dict[str, Any], table_header: str | None = None) -> str:
    """Convert a dictionary to TOML format."""
    lines: list[str] = []
    if table_header:
        lines.append(f"[{table_header}]")
    for key, value in data.items():
        if isinstance(value, bool):
            v_str = "true" if value else "false"
        elif isinstance(value, int | float):
            v_str = str(value)
        elif isinstance(value, str):
            v_str = json.dumps(value)
        elif isinstance(value, list | tuple):
            items = [json.dumps(str(item)) for item in value]
            v_str = f"[{', '.join(items)}]"
        elif isinstance(value, dict):
            sub_header = f"{table_header}.{key}" if table_header else key
            lines.append(_dict_to_toml(value, table_header=sub_header))
            continue
        else:
            continue
        lines.append(f"{key} = {v_str}")
    return "\n".join(lines) + "\n"


HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Log Anonymizer Playground & Workspace</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:ital,wght@0,400..700;1,400..700&family=Outfit:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-main: #090d16;
      --bg-card: rgba(15, 23, 42, 0.65);
      --bg-input: rgba(15, 23, 42, 0.85);
      --border-color: rgba(255, 255, 255, 0.08);
      --border-glow: rgba(99, 102, 241, 0.4);
      --text-main: #f8fafc;
      --text-muted: #94a3b8;
      --accent-cyan: #38bdf8;
      --accent-purple: #a855f7;
      --accent-indigo: #6366f1;
      --accent-blue: #3b82f6;
      --accent-green: #22c55e;
      --accent-red: #ef4444;
      --accent-yellow: #eab308;
      --font-ui: 'Outfit', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    /* Custom Dark Scrollbars */
    ::-webkit-scrollbar {
      width: 8px;
      height: 8px;
    }
    ::-webkit-scrollbar-track {
      background: rgba(15, 23, 42, 0.6);
      border-radius: 4px;
    }
    ::-webkit-scrollbar-thumb {
      background: rgba(51, 65, 85, 0.7);
      border-radius: 4px;
      border: 2px solid rgba(15, 23, 42, 0.6);
    }
    ::-webkit-scrollbar-thumb:hover {
      background: rgba(99, 102, 241, 0.7);
    }

    body {
      background-color: var(--bg-main);
      background-image:
        radial-gradient(circle at 15% 15%, rgba(56, 189, 248, 0.08) 0%, transparent 40%),
        radial-gradient(circle at 85% 75%, rgba(168, 85, 247, 0.08) 0%, transparent 40%),
        radial-gradient(circle at 50% 50%, rgba(99, 102, 241, 0.05) 0%, transparent 60%);
      background-attachment: fixed;
      color: var(--text-main);
      font-family: var(--font-ui);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      overflow-x: hidden;
    }

    header {
      background: var(--bg-card);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border-bottom: 1px solid var(--border-color);
      padding: 1.1rem 2.2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      box-shadow: 0 4px 24px 0 rgba(0, 0, 0, 0.35);
      z-index: 10;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }

    .brand h1 {
      font-size: 1.45rem;
      font-weight: 800;
      letter-spacing: -0.02em;
      background: linear-gradient(135deg, #38bdf8 0%, #a855f7 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .version-badge {
      background: rgba(51, 65, 85, 0.5);
      border: 1px solid rgba(255, 255, 255, 0.1);
      color: var(--accent-cyan);
      font-size: 0.75rem;
      padding: 0.25rem 0.65rem;
      border-radius: 9999px;
      font-weight: 600;
      letter-spacing: 0.03em;
    }

    .brand-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.35rem 0.85rem;
      border-radius: 9999px;
      font-size: 0.775rem;
      font-weight: 600;
      text-decoration: none;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.12), rgba(168, 85, 247, 0.12));
      border: 1px solid rgba(56, 189, 248, 0.3);
      color: var(--accent-cyan);
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
      box-shadow: 0 0 12px rgba(56, 189, 248, 0.1);
    }

    .brand-badge:hover {
      transform: translateY(-1px);
      border-color: rgba(168, 85, 247, 0.5);
      color: #c084fc;
      box-shadow: 0 0 16px rgba(168, 85, 247, 0.25);
    }

    .status-tag {
      font-size: 0.825rem;
      font-weight: 600;
      color: var(--accent-green);
      display: flex;
      align-items: center;
      gap: 0.5rem;
      background: rgba(34, 197, 94, 0.1);
      padding: 0.35rem 0.75rem;
      border-radius: 9999px;
      border: 1px solid rgba(34, 197, 94, 0.25);
    }

    .status-dot {
      width: 8px;
      height: 8px;
      background-color: var(--accent-green);
      border-radius: 50%;
      box-shadow: 0 0 10px var(--accent-green);
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.6; transform: scale(0.85); }
    }

    .nav-tabs {
      position: relative;
      display: flex;
      gap: 0.5rem;
      background: var(--bg-card);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      padding: 0.6rem 2.2rem;
      border-bottom: 1px solid var(--border-color);
      overflow-x: auto;
      z-index: 5;
    }

    .tab-btn {
      position: relative;
      background: transparent;
      border: 1px solid transparent;
      color: var(--text-muted);
      padding: 0.6rem 1.25rem;
      font-size: 0.875rem;
      font-weight: 600;
      font-family: var(--font-ui);
      border-radius: 0.5rem;
      cursor: pointer;
      transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
    }

    .tab-btn:hover {
      color: var(--text-main);
      background: rgba(255, 255, 255, 0.04);
    }

    .tab-btn:focus-visible {
      outline: none;
      box-shadow: 0 0 0 2px var(--accent-indigo);
    }

    .tab-btn.active {
      color: #ffffff;
      background: linear-gradient(135deg, rgba(59, 130, 246, 0.18), rgba(99, 102, 241, 0.18));
      border: 1px solid rgba(99, 102, 241, 0.35);
      box-shadow: 0 4px 14px 0 rgba(99, 102, 241, 0.2);
    }

    .tab-btn.active::after {
      content: '';
      position: absolute;
      bottom: -0.6rem;
      left: 15%;
      width: 70%;
      height: 2px;
      background: linear-gradient(90deg, var(--accent-cyan), var(--accent-purple));
      border-radius: 2px;
      box-shadow: 0 0 8px var(--accent-cyan);
    }

    main {
      flex: 1;
      padding: 1.8rem 2.2rem;
      max-width: 1650px;
      width: 100%;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
    }

    .tab-pane {
      display: none;
      flex-direction: column;
      gap: 1.5rem;
      width: 100%;
      animation: fadeIn 0.3s ease-in-out;
    }

    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }

    .tab-pane.active {
      display: flex;
    }

    .panel {
      background: var(--bg-card);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid var(--border-color);
      border-radius: 0.85rem;
      padding: 1.4rem;
      box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.37);
      transition: border-color 0.25s ease;
    }

    .panel:hover {
      border-color: rgba(255, 255, 255, 0.14);
    }

    .panel-title {
      font-size: 1.05rem;
      font-weight: 700;
      color: var(--text-main);
      margin-bottom: 1.1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      letter-spacing: -0.01em;
    }

    .controls-grid {
      display: grid;
      grid-template-columns: minmax(300px, 1fr) minmax(320px, 2fr);
      gap: 1.6rem;
    }

    @media (max-width: 960px) {
      .controls-grid {
        grid-template-columns: 1fr;
      }
    }

    .control-group {
      display: flex;
      flex-direction: column;
      gap: 0.85rem;
    }

    .control-label {
      font-size: 0.825rem;
      font-weight: 700;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }

    .mode-selector {
      display: flex;
      background: rgba(9, 13, 22, 0.7);
      padding: 0.3rem;
      border-radius: 0.6rem;
      border: 1px solid var(--border-color);
    }

    .mode-option {
      flex: 1;
      text-align: center;
    }

    .mode-option input {
      display: none;
    }

    .mode-option label {
      display: block;
      padding: 0.55rem 0.85rem;
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--text-muted);
      border-radius: 0.45rem;
      cursor: pointer;
      transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
    }

    .mode-option input:checked + label {
      background: linear-gradient(135deg, var(--accent-blue), var(--accent-indigo));
      color: #ffffff;
      font-weight: 700;
      box-shadow: 0 4px 12px rgba(59, 130, 246, 0.35);
    }

    .hash-key-container {
      display: flex;
      gap: 0.6rem;
      align-items: center;
      margin-top: 0.3rem;
    }

    .input-text {
      background: var(--bg-input);
      border: 1px solid var(--border-color);
      color: var(--text-main);
      padding: 0.6rem 0.85rem;
      border-radius: 0.5rem;
      font-size: 0.875rem;
      font-family: var(--font-mono);
      width: 100%;
      transition: all 0.2s ease;
    }

    .input-text:focus {
      outline: none;
      border-color: var(--accent-indigo);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.25);
      background: rgba(15, 23, 42, 0.95);
    }

    .detector-toolbar {
      display: flex;
      gap: 0.5rem;
      align-items: center;
    }

    .btn-sm {
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid var(--border-color);
      color: var(--text-muted);
      padding: 0.3rem 0.65rem;
      font-size: 0.775rem;
      font-weight: 600;
      font-family: var(--font-ui);
      border-radius: 0.4rem;
      cursor: pointer;
      transition: all 0.2s ease;
    }

    .btn-sm:hover {
      color: var(--text-main);
      border-color: var(--accent-cyan);
      background: rgba(56, 189, 248, 0.1);
    }

    .detectors-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
      gap: 0.6rem 0.85rem;
      max-height: 160px;
      overflow-y: auto;
      padding: 0.65rem;
      background: rgba(9, 13, 22, 0.6);
      border: 1px solid var(--border-color);
      border-radius: 0.6rem;
    }

    .checkbox-label {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      font-size: 0.85rem;
      font-weight: 500;
      color: var(--text-main);
      cursor: pointer;
      user-select: none;
      transition: color 0.15s ease;
    }

    .checkbox-label:hover {
      color: var(--accent-cyan);
    }

    .checkbox-label input[type="checkbox"] {
      accent-color: var(--accent-indigo);
      width: 15px;
      height: 15px;
      border-radius: 3px;
      cursor: pointer;
    }

    .stats-bar {
      display: flex;
      align-items: center;
      gap: 1.25rem;
      flex-wrap: wrap;
      padding: 0.85rem 1.4rem;
      background: var(--bg-card);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid var(--border-color);
      border-radius: 0.85rem;
      box-shadow: 0 4px 20px 0 rgba(0, 0, 0, 0.25);
    }

    .total-badge {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      font-size: 0.9rem;
      font-weight: 600;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.15), rgba(99, 102, 241, 0.15));
      color: var(--accent-cyan);
      padding: 0.45rem 0.95rem;
      border-radius: 0.6rem;
      border: 1px solid rgba(56, 189, 248, 0.35);
      box-shadow: 0 0 15px rgba(56, 189, 248, 0.12);
    }

    .total-badge strong {
      font-size: 1.05rem;
      font-weight: 800;
      background: linear-gradient(135deg, #38bdf8, #a855f7);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }

    .kind-badges {
      display: flex;
      gap: 0.55rem;
      flex-wrap: wrap;
      align-items: center;
    }

    .kind-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.775rem;
      font-weight: 600;
      background: rgba(9, 13, 22, 0.75);
      border: 1px solid var(--border-color);
      padding: 0.3rem 0.65rem;
      border-radius: 0.5rem;
      transition: all 0.2s ease;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.2);
    }

    .kind-badge:hover {
      border-color: rgba(168, 85, 247, 0.4);
      transform: translateY(-1px);
    }

    .kind-badge .count {
      background: linear-gradient(135deg, #8b5cf6, #ec4899);
      color: #ffffff;
      font-weight: 800;
      padding: 0.15rem 0.45rem;
      border-radius: 0.35rem;
      font-size: 0.725rem;
      box-shadow: 0 0 8px rgba(139, 92, 246, 0.4);
    }

    .workspace {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 1.6rem;
      flex: 1;
    }

    @media (max-width: 960px) {
      .workspace {
        grid-template-columns: 1fr;
      }
    }

    .editor-container {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-height: 440px;
    }

    .editor-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.6rem;
    }

    .editor-title {
      font-size: 0.925rem;
      font-weight: 700;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 0.5rem;
      letter-spacing: -0.01em;
    }

    .editor-actions {
      display: flex;
      gap: 0.55rem;
    }

    .btn {
      background: rgba(30, 41, 59, 0.7);
      border: 1px solid rgba(255, 255, 255, 0.1);
      color: var(--text-main);
      padding: 0.48rem 0.95rem;
      font-size: 0.825rem;
      font-weight: 600;
      font-family: var(--font-ui);
      border-radius: 0.5rem;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
      backdrop-filter: blur(8px);
    }

    .btn:hover {
      transform: translateY(-1.5px);
      border-color: rgba(56, 189, 248, 0.4);
      color: var(--accent-cyan);
      box-shadow: 0 4px 12px rgba(56, 189, 248, 0.15);
    }

    .btn:active {
      transform: translateY(0);
    }

    .btn-primary {
      background: linear-gradient(135deg, #3b82f6 0%, #6366f1 100%);
      border: 1px solid rgba(99, 102, 241, 0.5);
      color: #ffffff;
      box-shadow: 0 4px 14px 0 rgba(99, 102, 241, 0.35);
    }

    .btn-primary:hover {
      background: linear-gradient(135deg, #2563eb 0%, #4f46e5 100%);
      border-color: rgba(168, 85, 247, 0.6);
      color: #ffffff;
      box-shadow: 0 6px 20px 0 rgba(99, 102, 241, 0.5);
      transform: translateY(-2px);
    }

    .btn-danger {
      background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
      border-color: rgba(239, 68, 68, 0.5);
      color: #ffffff;
    }

    .btn-danger:hover {
      background: linear-gradient(135deg, #dc2626 0%, #b91c1c 100%);
      color: #ffffff;
      box-shadow: 0 4px 14px rgba(239, 68, 68, 0.35);
      transform: translateY(-1.5px);
    }

    textarea {
      flex: 1;
      width: 100%;
      height: 100%;
      min-height: 320px;
      background: rgba(9, 13, 22, 0.85);
      border: 1px solid var(--border-color);
      border-radius: 0.6rem;
      padding: 1rem;
      color: var(--text-main);
      font-family: var(--font-mono);
      font-size: 0.875rem;
      line-height: 1.6;
      resize: vertical;
      white-space: pre;
      transition: all 0.2s ease;
    }

    textarea:focus {
      outline: none;
      border-color: var(--accent-indigo);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.25);
      background: rgba(9, 13, 22, 0.95);
    }

    #output-text {
      background: rgba(6, 10, 19, 0.95);
      color: #38bdf8;
    }

    /* Form Grid Layouts */
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 1.1rem;
    }

    .table-container {
      overflow-x: auto;
      border: 1px solid var(--border-color);
      border-radius: 0.6rem;
      background: rgba(9, 13, 22, 0.5);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.875rem;
      text-align: left;
    }

    th, td {
      padding: 0.8rem 1.1rem;
      border-bottom: 1px solid var(--border-color);
    }

    th {
      background: rgba(15, 23, 42, 0.8);
      color: var(--text-muted);
      font-weight: 700;
      letter-spacing: 0.03em;
    }

    tr:last-child td {
      border-bottom: none;
    }

    .toast {
      position: fixed;
      bottom: 2rem;
      right: 2rem;
      background: rgba(15, 23, 42, 0.92);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      color: var(--accent-cyan);
      border: 1px solid rgba(56, 189, 248, 0.4);
      padding: 0.85rem 1.4rem;
      border-radius: 0.65rem;
      font-size: 0.875rem;
      font-weight: 600;
      opacity: 0;
      transform: translateY(16px) scale(0.95);
      transition: all 0.3s cubic-bezier(0.34, 1.56, 0.64, 1);
      pointer-events: none;
      z-index: 100;
      box-shadow: 0 10px 30px -5px rgba(0, 0, 0, 0.5), 0 0 15px rgba(56, 189, 248, 0.2);
      display: flex;
      align-items: center;
      gap: 0.6rem;
    }

    .toast.show {
      opacity: 1;
      transform: translateY(0) scale(1);
    }

    footer {
      text-align: center;
      padding: 1.2rem;
      font-size: 0.825rem;
      color: var(--text-muted);
      border-top: 1px solid var(--border-color);
      background: var(--bg-card);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      margin-top: auto;
    }

    .footer-link {
      color: var(--accent-cyan);
      text-decoration: none;
      font-weight: 600;
      transition: color 0.2s ease;
    }

    .footer-link:hover {
      color: #c084fc;
      text-decoration: underline;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>🔒 Log Anonymizer</h1>
      <span class="version-badge">Web UI Playground</span>
      <a href="https://insec.in" target="_blank" class="brand-badge">
        <span>Created by Abhirup Guha (insec.in)</span>
      </a>
    </div>
    <div class="status-tag">
      <span class="status-dot"></span> Local Processing Engine Ready
    </div>
  </header>

  <nav class="nav-tabs">
    <button class="tab-btn active" data-tab="playground-tab">⚡ Live Playground</button>
    <button class="tab-btn" data-tab="batch-tab">📁 Local Batch Manager</button>
    <button class="tab-btn" data-tab="config-tab">⚙️ Config & Custom Rules</button>
    <button class="tab-btn" data-tab="mapping-tab">🔄 Reversible Mapping Portal</button>
  </nav>

  <main>
    <!-- TAB 1: Live Playground -->
    <div id="playground-tab" class="tab-pane active">
      <div class="panel">
        <div class="controls-grid">
          <div class="control-group">
            <div class="control-label">Anonymization Mode</div>
            <div class="mode-selector">
              <div class="mode-option">
                <input type="radio" id="mode-redact" name="mode" value="redact" checked>
                <label for="mode-redact">Redact</label>
              </div>
              <div class="mode-option">
                <input type="radio" id="mode-hash" name="mode" value="hash">
                <label for="mode-hash">Hash</label>
              </div>
              <div class="mode-option">
                <input type="radio" id="mode-placeholder" name="mode" value="placeholder">
                <label for="mode-placeholder">Placeholder</label>
              </div>
            </div>

            <div id="hash-options" class="hash-key-container" style="display: none;">
              <input type="text" id="hash-key" class="input-text" placeholder="HMAC Key (optional)">
              <input type="number" id="hash-length" class="input-text" style="width: 90px;" min="4" max="64" value="8" title="Hash Length">
            </div>

            <div style="margin-top: 0.5rem;">
              <label class="checkbox-label">
                <input type="checkbox" id="parse-json">
                <span>Parse JSON lines (anonymize object fields)</span>
              </label>
            </div>
          </div>

          <div class="control-group">
            <div class="panel-title" style="margin-bottom: 0.5rem;">
              <span class="control-label">Built-in Detectors</span>
              <div class="detector-toolbar">
                <button class="btn-sm" id="btn-select-all">Select All</button>
                <button class="btn-sm" id="btn-deselect-all">Deselect All</button>
                <button class="btn-sm" id="btn-reset-default">Default</button>
              </div>
            </div>
            <div class="detectors-grid" id="detectors-list">
              <!-- Dynamically loaded -->
            </div>
          </div>
        </div>
      </div>

      <div class="stats-bar">
        <div class="total-badge">
          <span>Redacted Items:</span>
          <strong id="total-count">0</strong>
        </div>
        <div class="kind-badges" id="kind-counts">
          <span style="font-size: 0.8rem; color: var(--text-muted);">No redactions detected</span>
        </div>
      </div>

      <div class="workspace">
        <div class="editor-container">
          <div class="editor-header">
            <div class="editor-title">📄 Raw Log Input</div>
            <div class="editor-actions">
              <button class="btn" id="btn-sample">Sample Log</button>
              <button class="btn" id="btn-upload">📁 Upload File</button>
              <button class="btn" id="btn-clear">Clear</button>
              <input type="file" id="file-input" style="display: none;" accept=".log,.txt,.json,.csv,*">
            </div>
          </div>
          <textarea id="input-text" placeholder="Paste or type raw log text here..."></textarea>
        </div>

        <div class="editor-container">
          <div class="editor-header">
            <div class="editor-title">✨ Anonymized Live Output</div>
            <div class="editor-actions">
              <button class="btn" id="btn-copy">📋 Copy</button>
              <button class="btn btn-primary" id="btn-download">📥 Download Output</button>
            </div>
          </div>
          <textarea id="output-text" readonly placeholder="Anonymized result will appear here live..."></textarea>
        </div>
      </div>
    </div>

    <!-- TAB 2: Local Batch Manager -->
    <div id="batch-tab" class="tab-pane">
      <div class="panel">
        <div class="panel-title">📁 Batch Log Anonymizer (File & Directory Processing)</div>
        <div style="display: flex; flex-direction: column; gap: 1rem;">
          <div class="form-grid">
            <div>
              <label class="control-label">Input File or Directory Path *</label>
              <input type="text" id="batch-input" class="input-text" placeholder="e.g. ./logs or /var/log/app.log">
            </div>
            <div>
              <label class="control-label">Output Path (Optional)</label>
              <input type="text" id="batch-output" class="input-text" placeholder="e.g. ./anonymized_logs">
            </div>
            <div>
              <label class="control-label">Mode</label>
              <select id="batch-mode" class="input-text">
                <option value="redact">Redact</option>
                <option value="hash">Hash</option>
                <option value="placeholder">Placeholder</option>
              </select>
            </div>
            <div>
              <label class="control-label">Glob Pattern</label>
              <input type="text" id="batch-glob" class="input-text" value="*.log">
            </div>
            <div>
              <label class="control-label">Backup Extension</label>
              <input type="text" id="batch-backup-ext" class="input-text" placeholder="e.g. .bak">
            </div>
            <div>
              <label class="control-label">Parallel Jobs (-j)</label>
              <input type="number" id="batch-jobs" class="input-text" value="1" min="1" max="64">
            </div>
          </div>

          <div style="display: flex; gap: 1.5rem; flex-wrap: wrap;">
            <label class="checkbox-label">
              <input type="checkbox" id="batch-recursive" checked>
              <span>Recursive Directory Scanning (-r)</span>
            </label>
            <label class="checkbox-label">
              <input type="checkbox" id="batch-inplace">
              <span>In-Place File Editing (-i)</span>
            </label>
            <label class="checkbox-label">
              <input type="checkbox" id="batch-dryrun">
              <span>Dry-Run (Count Matches Only)</span>
            </label>
            <label class="checkbox-label">
              <input type="checkbox" id="batch-parsejson">
              <span>Parse JSON Lines</span>
            </label>
          </div>

          <div style="margin-top: 0.5rem;">
            <button class="btn btn-primary" id="btn-run-batch">🚀 Run Batch Job</button>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title">📊 Batch Execution Results</div>
        <div id="batch-results" style="min-height: 120px;">
          <span style="color: var(--text-muted); font-size: 0.9rem;">No batch jobs executed yet. Specify path parameters above and click "Run Batch Job".</span>
        </div>
      </div>
    </div>

    <!-- TAB 3: Config & Custom Rules -->
    <div id="config-tab" class="tab-pane">
      <div class="workspace">
        <div class="panel" style="display:flex; flex-direction:column; gap:1rem;">
          <div class="panel-title">
            <span>⚙️ Config Manager</span>
            <button class="btn" id="btn-load-config">🔄 Reload</button>
          </div>
          <div>
            <label class="control-label">Configuration File Path</label>
            <input type="text" id="config-file-path" class="input-text" placeholder=".log-anonymizer.toml or pyproject.toml">
          </div>
          <div style="flex:1; display:flex; flex-direction:column;">
            <label class="control-label" style="margin-bottom:0.5rem;">TOML Configuration Content</label>
            <textarea id="config-editor" placeholder="[tool.log-anonymizer]&#10;mode = &quot;redact&quot;&#10;recursive = true&#10;glob = &quot;*.log&quot;"></textarea>
          </div>
          <div>
            <button class="btn btn-primary" id="btn-save-config">💾 Save Configuration</button>
          </div>
        </div>

        <div class="panel" style="display:flex; flex-direction:column; gap:1rem;">
          <div class="panel-title">✨ Custom TOML Rules Creator & Tester</div>
          <div>
            <label class="control-label">Custom Rule TOML Definition</label>
            <textarea id="custom-rule-editor" style="height: 150px; min-height: 150px;">[[rules]]
name = "employee_id"
kind = "employee_id"
pattern = 'EMP-\\d{5}'

[[rules]]
name = "api_token"
kind = "api_token"
pattern = 'TKN_[A-Za-z0-9]{16}'</textarea>
          </div>
          <div>
            <label class="control-label">Sample Test Text</label>
            <textarea id="custom-rule-test-text" style="height: 80px; min-height: 80px;" placeholder="Enter sample log line to test custom rules against...">User EMP-98765 authenticated using API token TKN_abcdef1234567890.</textarea>
          </div>
          <div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap;">
            <input type="text" id="custom-rule-save-path" class="input-text" style="flex:1; min-width: 200px;" placeholder="Optional save file path (e.g. my_rules.toml)">
            <button class="btn" id="btn-test-rule">🧪 Test Rule</button>
            <button class="btn btn-primary" id="btn-save-rule">💾 Save Rule File</button>
          </div>
          <div id="custom-rule-results" style="background: rgba(9, 13, 22, 0.6); border: 1px solid var(--border-color); padding: 0.75rem; border-radius: 0.5rem; font-size: 0.85rem;">
            <span style="color: var(--text-muted);">Click "Test Rule" to validate regex patterns and preview matches.</span>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 4: Reversible Mapping Portal -->
    <div id="mapping-tab" class="tab-pane">
      <div class="panel">
        <div class="panel-title">
          <span>🔄 Mapping Dictionary Portal</span>
          <div class="editor-actions">
            <button class="btn" id="btn-refresh-mapping">🔄 Refresh</button>
            <button class="btn" id="btn-export-mapping">📥 Export JSON</button>
            <button class="btn btn-danger" id="btn-clear-mapping">🗑️ Clear Mapping</button>
          </div>
        </div>
        <div style="display:flex; gap:1rem; align-items:center; margin-bottom:1rem; flex-wrap:wrap;">
          <input type="text" id="mapping-search" class="input-text" style="max-width: 400px;" placeholder="Filter tokens or original values...">
          <div class="total-badge">
            <span>Stored Entries:</span>
            <strong id="mapping-count">0</strong>
          </div>
        </div>
        <div class="table-container" style="max-height: 280px;">
          <table>
            <thead>
              <tr>
                <th>Token / Placeholder</th>
                <th>Original Value</th>
              </tr>
            </thead>
            <tbody id="mapping-table-body">
              <tr>
                <td colspan="2" style="text-align: center; color: var(--text-muted);">No mapping entries stored in session</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title">🔓 Log Text De-Anonymization / Revert Tool</div>
        <div class="workspace" style="min-height: auto;">
          <div class="editor-container" style="min-height: 220px;">
            <div class="editor-header">
              <div class="editor-title">🔒 Anonymized Text (Containing Tokens)</div>
              <button class="btn btn-primary" id="btn-revert-text">🔓 Revert Text</button>
            </div>
            <textarea id="revert-input" style="height: 180px; min-height: 150px;" placeholder="Paste anonymized text containing <<<PLACEHOLDER>>> or [HASH] tokens..."></textarea>
          </div>
          <div class="editor-container" style="min-height: 220px;">
            <div class="editor-header">
              <div class="editor-title">✨ Restored Original Text</div>
            </div>
            <textarea id="revert-output" readonly style="height: 180px; min-height: 150px;" placeholder="Reverted text will appear here..."></textarea>
          </div>
        </div>
      </div>
    </div>
  </main>

  <div id="toast" class="toast">Copied to clipboard!</div>

  <footer>
    Log Anonymizer Web UI — Created by <a href="https://insec.in" target="_blank" class="footer-link">Abhirup Guha (insec.in)</a> • All processing is 100% local
  </footer>

  <script>
    const SAMPLE_LOG = `2026-08-01 10:15:30 [INFO] User alice@example.com logged in from 192.168.1.50 with MAC 00:1A:2B:3C:4D:5E.
2026-08-01 10:15:32 [WARN] Payment failed for card 4532-0123-4567-8910 (SSN: 123-45-6789).
2026-08-01 10:15:35 [DEBUG] AWS Key: AKIAIOSFODNN7EXAMPLE, GCP Key: AIzaSyD9xX1234567890abcdef123456789.
2026-08-01 10:15:40 [INFO] Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature`;

    let detectorsData = [];

    // DOM Elements
    const inputText = document.getElementById('input-text');
    const outputText = document.getElementById('output-text');
    const detectorsList = document.getElementById('detectors-list');
    const totalCountEl = document.getElementById('total-count');
    const kindCountsEl = document.getElementById('kind-counts');
    const hashOptions = document.getElementById('hash-options');
    const hashKeyInput = document.getElementById('hash-key');
    const hashLengthInput = document.getElementById('hash-length');
    const parseJsonCheckbox = document.getElementById('parse-json');
    const fileInput = document.getElementById('file-input');
    const toast = document.getElementById('toast');

    // Debounce helper
    function debounce(fn, delay) {
      let timer = null;
      return function(...args) {
        clearTimeout(timer);
        timer = setTimeout(() => fn.apply(this, args), delay);
      };
    }

    function escapeHtml(str) {
      if (!str) return '';
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }

    function showToast(msg) {
      toast.textContent = msg;
      toast.classList.add('show');
      setTimeout(() => toast.classList.remove('show'), 2500);
    }

    // Tab Navigation
    document.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        const tabId = btn.dataset.tab;
        document.getElementById(tabId).classList.add('active');
        if (tabId === 'mapping-tab') loadMapping();
        if (tabId === 'config-tab') loadConfig();
      });
    });

    // Detectors loading & rendering
    async function loadDetectors() {
      try {
        const resp = await fetch('/api/detectors');
        const data = await resp.json();
        detectorsData = data.detectors || [];
        renderDetectors();
      } catch (err) {
        console.error('Failed to load detectors:', err);
      }
    }

    function renderDetectors() {
      detectorsList.innerHTML = '';
      detectorsData.forEach(d => {
        const label = document.createElement('label');
        label.className = 'checkbox-label';
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.value = d.kind;
        checkbox.checked = d.enabled_by_default;
        checkbox.dataset.default = d.enabled_by_default;
        checkbox.addEventListener('change', triggerAnonymize);

        const span = document.createElement('span');
        span.textContent = d.name;

        label.appendChild(checkbox);
        label.appendChild(span);
        detectorsList.appendChild(label);
      });
    }

    function getSelectedMode() {
      const selected = document.querySelector('input[name="mode"]:checked');
      return selected ? selected.value : 'redact';
    }

    function getSelectedDetectors() {
      const checkboxes = detectorsList.querySelectorAll('input[type="checkbox"]');
      const selected = [];
      checkboxes.forEach(cb => {
        if (cb.checked) selected.push(cb.value);
      });
      return selected;
    }

    async function anonymize() {
      const text = inputText.value;
      const mode = getSelectedMode();
      const detectors = getSelectedDetectors();
      const hashKey = hashKeyInput.value.trim();
      const hashLength = parseInt(hashLengthInput.value, 10) || 8;
      const parseJson = parseJsonCheckbox.checked;

      const payload = {
        text: text,
        mode: mode,
        detectors: detectors,
        parse_json: parseJson
      };

      if (mode === 'hash') {
        if (hashKey) payload.hash_key = hashKey;
        payload.hash_length = hashLength;
      }

      try {
        const resp = await fetch('/api/anonymize', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        if (!resp.ok) {
          const errData = await resp.json();
          outputText.value = `Error: ${errData.error || 'Failed to anonymize'}`;
          return;
        }

        const res = await resp.json();
        outputText.value = res.anonymized_text || '';
        updateMetrics(res.total || 0, res.counts || {});
      } catch (err) {
        console.error('Anonymize request error:', err);
      }
    }

    const triggerAnonymize = debounce(anonymize, 200);

    function updateMetrics(total, counts) {
      totalCountEl.textContent = total;
      kindCountsEl.innerHTML = '';

      const kinds = Object.keys(counts);
      if (kinds.length === 0) {
        kindCountsEl.innerHTML = '<span style="font-size: 0.8rem; color: var(--text-muted);">No redactions detected</span>';
        return;
      }

      kinds.sort((a, b) => counts[b] - counts[a]);
      kinds.forEach(kind => {
        const badge = document.createElement('div');
        badge.className = 'kind-badge';
        badge.innerHTML = `<span>${kind}</span><span class="count">${counts[kind]}</span>`;
        kindCountsEl.appendChild(badge);
      });
    }

    // Batch Processing JS
    document.getElementById('btn-run-batch').addEventListener('click', async () => {
      const input = document.getElementById('batch-input').value.trim();
      if (!input) {
        showToast('Please specify an input file or directory path');
        return;
      }
      const output = document.getElementById('batch-output').value.trim();
      const mode = document.getElementById('batch-mode').value;
      const glob = document.getElementById('batch-glob').value.trim() || '*.log';
      const backupExt = document.getElementById('batch-backup-ext').value.trim();
      const jobs = parseInt(document.getElementById('batch-jobs').value, 10) || 1;
      const recursive = document.getElementById('batch-recursive').checked;
      const inPlace = document.getElementById('batch-inplace').checked;
      const dryRun = document.getElementById('batch-dryrun').checked;
      const parseJson = document.getElementById('batch-parsejson').checked;

      const payload = {
        input: input,
        output: output || null,
        mode: mode,
        glob: glob,
        backup_ext: backupExt || null,
        jobs: jobs,
        recursive: recursive,
        in_place: inPlace,
        dry_run: dryRun,
        parse_json: parseJson
      };

      const resultsBox = document.getElementById('batch-results');
      resultsBox.innerHTML = '<div style="color: var(--accent-cyan);">Processing batch job...</div>';

      try {
        const resp = await fetch('/api/batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const res = await resp.json();
        if (!resp.ok) {
          resultsBox.innerHTML = `<div style="color: var(--accent-red);">Batch Error: ${escapeHtml(res.error || 'Failed')}</div>`;
          return;
        }

        let html = `<div style="margin-bottom: 0.5rem; color: var(--accent-green); font-weight: 600;">
          ✅ Batch Completed: ${res.files_count} files processed (${res.total} redactions)
        </div>`;
        if (res.counts && Object.keys(res.counts).length > 0) {
          html += '<div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-bottom: 0.5rem;">';
          for (const [k, v] of Object.entries(res.counts)) {
            html += `<span class="kind-badge">${k}: ${v}</span>`;
          }
          html += '</div>';
        }
        if (res.processed_files && res.processed_files.length > 0) {
          html += '<div style="font-size:0.85rem; color:var(--text-muted); max-height: 140px; overflow-y:auto; background:var(--bg-main); padding:0.5rem; border-radius:0.375rem;">';
          res.processed_files.forEach(f => {
            html += `<div>• ${escapeHtml(f)}</div>`;
          });
          html += '</div>';
        }
        if (res.errors && res.errors.length > 0) {
          html += '<div style="color: var(--accent-red); margin-top:0.5rem;">Errors:<br>' + res.errors.map(e => escapeHtml(e)).join('<br>') + '</div>';
        }
        resultsBox.innerHTML = html;
        showToast('Batch job completed!');
      } catch (err) {
        resultsBox.innerHTML = `<div style="color: var(--accent-red);">Error: ${escapeHtml(err.message)}</div>`;
      }
    });

    // Config Manager JS
    async function loadConfig() {
      const path = document.getElementById('config-file-path').value.trim();
      const url = path ? `/api/config?path=${encodeURIComponent(path)}` : '/api/config';
      try {
        const resp = await fetch(url);
        const res = await resp.json();
        if (resp.ok) {
          document.getElementById('config-file-path').value = res.config_file || '';
          document.getElementById('config-editor').value = res.raw_toml || '';
          showToast('Config loaded');
        } else {
          showToast(`Config error: ${res.error}`);
        }
      } catch (err) {
        console.error('Failed to load config:', err);
      }
    }

    document.getElementById('btn-load-config').addEventListener('click', loadConfig);
    document.getElementById('btn-save-config').addEventListener('click', async () => {
      const path = document.getElementById('config-file-path').value.trim();
      const rawToml = document.getElementById('config-editor').value;
      try {
        const resp = await fetch('/api/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config_file: path || null, raw_toml: rawToml })
        });
        const res = await resp.json();
        if (resp.ok) {
          showToast('Configuration saved successfully!');
          if (res.config_file) document.getElementById('config-file-path').value = res.config_file;
        } else {
          showToast(`Save error: ${res.error}`);
        }
      } catch (err) {
        showToast('Error saving configuration');
      }
    });

    // Custom Rules JS
    document.getElementById('btn-test-rule').addEventListener('click', async () => {
      const ruleToml = document.getElementById('custom-rule-editor').value;
      const testText = document.getElementById('custom-rule-test-text').value;
      const resultsDiv = document.getElementById('custom-rule-results');

      try {
        const resp = await fetch('/api/rules/custom', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rule_toml: ruleToml, test_text: testText })
        });
        const res = await resp.json();
        if (!resp.ok) {
          resultsDiv.innerHTML = `<div style="color: var(--accent-red);">Validation Error: ${escapeHtml(res.error || 'Failed')}</div>`;
          return;
        }
        let html = `<div style="color: var(--accent-green); font-weight: 600; margin-bottom: 0.5rem;">
          ✅ Rule Valid! (${res.rules_count} rule(s) loaded, ${res.matches ? res.matches.length : 0} match(es) found)
        </div>`;
        if (res.anonymized_text) {
          html += `<div style="margin-bottom: 0.25rem;"><span class="control-label">Anonymized Output Preview:</span></div>
          <textarea readonly style="width:100%; height:70px; min-height:60px; background:var(--bg-main); border:1px solid var(--border-color); color:var(--text-main); font-family:var(--font-mono); padding:0.5rem; border-radius:0.375rem;">${escapeHtml(res.anonymized_text)}</textarea>`;
        }
        resultsDiv.innerHTML = html;
      } catch (err) {
        resultsDiv.innerHTML = `<div style="color: var(--accent-red);">Error: ${escapeHtml(err.message)}</div>`;
      }
    });

    document.getElementById('btn-save-rule').addEventListener('click', async () => {
      const ruleToml = document.getElementById('custom-rule-editor').value;
      const savePath = document.getElementById('custom-rule-save-path').value.trim();
      if (!savePath) {
        showToast('Please specify a file path to save rules');
        return;
      }
      try {
        const resp = await fetch('/api/rules/custom', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rule_toml: ruleToml, save_path: savePath })
        });
        const res = await resp.json();
        if (resp.ok) {
          showToast(`Rule saved to ${res.saved_path}`);
        } else {
          showToast(`Save error: ${res.error}`);
        }
      } catch (err) {
        showToast('Error saving custom rule');
      }
    });

    // Mapping Portal JS
    async function loadMapping() {
      const query = document.getElementById('mapping-search').value.trim();
      const url = query ? `/api/mapping?q=${encodeURIComponent(query)}` : '/api/mapping';
      try {
        const resp = await fetch(url);
        const data = await resp.json();
        renderMapping(data.mapping || {});
      } catch (err) {
        console.error('Error loading mapping:', err);
      }
    }

    function renderMapping(mapping) {
      const tbody = document.getElementById('mapping-table-body');
      const countEl = document.getElementById('mapping-count');
      const keys = Object.keys(mapping);
      countEl.textContent = keys.length;
      if (keys.length === 0) {
        tbody.innerHTML = '<tr><td colspan="2" style="text-align:center; color: var(--text-muted);">No mapping entries stored in session</td></tr>';
        return;
      }
      tbody.innerHTML = keys.map(k => `
        <tr>
          <td style="font-family: var(--font-mono); color: var(--accent-cyan);">${escapeHtml(k)}</td>
          <td style="font-family: var(--font-mono); color: var(--accent-green);">${escapeHtml(mapping[k])}</td>
        </tr>
      `).join('');
    }

    document.getElementById('btn-refresh-mapping').addEventListener('click', loadMapping);
    document.getElementById('mapping-search').addEventListener('input', debounce(loadMapping, 200));

    document.getElementById('btn-clear-mapping').addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/mapping', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'clear' })
        });
        if (resp.ok) {
          showToast('Cleared session mapping');
          loadMapping();
        }
      } catch (err) {
        showToast('Error clearing mapping');
      }
    });

    document.getElementById('btn-export-mapping').addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/mapping', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'export' })
        });
        const data = await resp.json();
        const jsonStr = data.json_str || JSON.stringify(data.mapping || {}, null, 2);
        const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'mapping_tokens.json';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast('Exported mapping JSON');
      } catch (err) {
        showToast('Error exporting mapping');
      }
    });

    document.getElementById('btn-revert-text').addEventListener('click', async () => {
      const text = document.getElementById('revert-input').value;
      if (!text) return;
      try {
        const resp = await fetch('/api/mapping', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'revert', text: text })
        });
        const res = await resp.json();
        document.getElementById('revert-output').value = res.reverted_text || '';
        showToast(`Reverted ${res.replaced_count || 0} token match(es)`);
      } catch (err) {
        showToast('Error reverting text');
      }
    });

    // Playground Listeners
    inputText.addEventListener('input', triggerAnonymize);
    hashKeyInput.addEventListener('input', triggerAnonymize);
    hashLengthInput.addEventListener('input', triggerAnonymize);
    parseJsonCheckbox.addEventListener('change', triggerAnonymize);

    document.querySelectorAll('input[name="mode"]').forEach(radio => {
      radio.addEventListener('change', (e) => {
        if (e.target.value === 'hash') {
          hashOptions.style.display = 'flex';
        } else {
          hashOptions.style.display = 'none';
        }
        triggerAnonymize();
      });
    });

    document.getElementById('btn-select-all').addEventListener('click', () => {
      detectorsList.querySelectorAll('input[type="checkbox"]').forEach(cb => cb.checked = true);
      triggerAnonymize();
    });

    document.getElementById('btn-deselect-all').addEventListener('click', () => {
      detectorsList.querySelectorAll('input[type="checkbox"]').forEach(cb => cb.checked = false);
      triggerAnonymize();
    });

    document.getElementById('btn-reset-default').addEventListener('click', () => {
      detectorsList.querySelectorAll('input[type="checkbox"]').forEach(cb => {
        cb.checked = cb.dataset.default === 'true';
      });
      triggerAnonymize();
    });

    document.getElementById('btn-sample').addEventListener('click', () => {
      inputText.value = SAMPLE_LOG;
      triggerAnonymize();
    });

    document.getElementById('btn-clear').addEventListener('click', () => {
      inputText.value = '';
      outputText.value = '';
      updateMetrics(0, {});
    });

    document.getElementById('btn-upload').addEventListener('click', () => {
      fileInput.click();
    });

    fileInput.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (event) => {
        inputText.value = event.target.result;
        triggerAnonymize();
      };
      reader.readAsText(file);
      fileInput.value = '';
    });

    document.getElementById('btn-copy').addEventListener('click', () => {
      if (!outputText.value) return;
      navigator.clipboard.writeText(outputText.value).then(() => {
        showToast('Copied output to clipboard!');
      });
    });

    document.getElementById('btn-download').addEventListener('click', () => {
      const content = outputText.value;
      if (!content) return;
      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'anonymized_output.log';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Downloaded anonymized file!');
    });

    // Initialize
    window.addEventListener('DOMContentLoaded', async () => {
      await loadDetectors();
      inputText.value = SAMPLE_LOG;
      anonymize();
    });
  </script>
</body>
</html>
"""


class AnonymizerWebHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for the log-anonymizer Web UI and REST API."""

    def log_message(self, format: str, *args: Any) -> None:
        """Standard log output to stderr."""
        sys.stderr.write(
            f"{self.address_string()} - - [{self.log_date_time_string()}] {format % args}\n"
        )

    def do_GET(self) -> None:
        """Handle GET requests for HTML UI, detectors, mapping, and config API."""
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query_params = urllib.parse.parse_qs(parsed_url.query)

        if path in ("/", "/index.html"):
            self._send_response(200, "text/html; charset=utf-8", HTML_CONTENT.encode("utf-8"))

        elif path == "/api/detectors":
            all_rules = builtin_rules()
            detectors = [
                {
                    "name": r.name,
                    "kind": r.kind,
                    "enabled_by_default": r.enabled_by_default,
                }
                for r in all_rules
            ]
            res_data = json.dumps({"detectors": detectors}).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_data)

        elif path == "/api/mapping":
            mapping = get_session_mapping()
            query_val = query_params.get("q", [None])[0] or query_params.get("search", [None])[0]
            if query_val:
                q_lower = query_val.lower()
                mapping = {
                    k: v for k, v in mapping.items() if q_lower in k.lower() or q_lower in v.lower()
                }
            res_body = json.dumps(
                {
                    "mapping": mapping,
                    "count": len(mapping),
                }
            ).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        elif path == "/api/config":
            config_path_param = (
                query_params.get("path", [None])[0] or query_params.get("config_path", [None])[0]
            )
            if config_path_param:
                target_path = Path(config_path_param)
            else:
                cwd = Path.cwd()
                if (cwd / ".log-anonymizer.toml").is_file():
                    target_path = cwd / ".log-anonymizer.toml"
                elif (cwd / "pyproject.toml").is_file():
                    target_path = cwd / "pyproject.toml"
                else:
                    target_path = cwd / ".log-anonymizer.toml"

            exists = target_path.is_file()
            raw_toml = ""
            config_dict = {}

            if exists:
                try:
                    raw_toml = target_path.read_text(encoding="utf-8")
                    config_dict = _load_config_dict(str(target_path))
                except Exception as err:
                    self._send_error_json(400, f"Error reading configuration file: {err}")
                    return

            res_body = json.dumps(
                {
                    "config_file": str(target_path),
                    "exists": exists,
                    "config": config_dict,
                    "raw_toml": raw_toml,
                }
            ).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        else:
            self.send_error(404, "Not Found")

    def do_POST(self) -> None:
        """Handle POST requests for log anonymization, batch processing, config, and rules."""
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path

        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b""
        try:
            data = json.loads(body.decode("utf-8")) if body else {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_error_json(400, "Invalid JSON payload")
            return

        if path == "/api/anonymize":
            self._handle_post_anonymize(data)
        elif path == "/api/mapping":
            self._handle_post_mapping(data)
        elif path == "/api/batch":
            self._handle_post_batch(data)
        elif path == "/api/config":
            self._handle_post_config(data)
        elif path == "/api/rules/custom":
            self._handle_post_custom_rules(data)
        else:
            self.send_error(404, "Not Found")

    def _handle_post_anonymize(self, data: dict[str, Any]) -> None:
        text = data.get("text", "")
        mode_str = data.get("mode", "redact")
        detectors = data.get("detectors")
        hash_key_val = data.get("hash_key")
        hash_key = str(hash_key_val).encode("utf-8") if hash_key_val is not None else None
        hash_length = int(data.get("hash_length", 8))
        allow_domains = data.get("allow_domains")
        allow_ips = data.get("allow_ips")
        parse_json = bool(data.get("parse_json", False))

        try:
            all_builtins = builtin_rules()
            all_kinds = {r.kind for r in all_builtins}

            if detectors is not None:
                enable = set(detectors)
                disable = all_kinds - enable
                rules = resolve_rules(disable=disable, enable=enable)
            else:
                rules = resolve_rules()

            mode = build_mode(mode_str, hash_key=hash_key, hash_length=hash_length)
        except ValueError as err:
            self._send_error_json(400, str(err))
            return

        lines = text.splitlines(keepends=True)
        output_lines: list[str] = []
        counts: dict[str, int] = {}

        for line in lines:
            rewritten, matches = anonymize_line(
                line,
                rules,
                mode,
                allow_domains=allow_domains,
                allow_ips=allow_ips,
                parse_json=parse_json,
            )
            output_lines.append(rewritten)
            for m in matches:
                kind = m[2]
                counts[kind] = counts.get(kind, 0) + 1

        if hasattr(mode, "get_mapping"):
            update_session_mapping(mode.get_mapping())

        res_body = json.dumps(
            {
                "anonymized_text": "".join(output_lines),
                "counts": counts,
                "total": sum(counts.values()),
            }
        ).encode("utf-8")

        self._send_response(200, "application/json; charset=utf-8", res_body)

    def _handle_post_mapping(self, data: dict[str, Any]) -> None:
        action = data.get("action")
        if action == "clear":
            clear_session_mapping()
            res_body = json.dumps({"success": True, "count": 0, "mapping": {}}).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        elif action == "export":
            mapping = get_session_mapping()
            res_body = json.dumps(
                {
                    "mapping": mapping,
                    "count": len(mapping),
                    "json_str": json.dumps(mapping, indent=2),
                }
            ).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        elif action == "revert" or "text" in data:
            text = data.get("text", "")
            mapping = get_session_mapping()
            reverted, count = revert_text_with_mapping(text, mapping)
            res_body = json.dumps(
                {
                    "reverted_text": reverted,
                    "replaced_count": count,
                    "mapping_used_count": len(mapping),
                }
            ).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        elif action in ("set", "import") or "mapping" in data:
            new_map = data.get("mapping", {})
            if not isinstance(new_map, dict):
                self._send_error_json(400, "mapping parameter must be a JSON object dictionary")
                return
            set_session_mapping(new_map)
            res_body = json.dumps(
                {"success": True, "count": len(new_map), "mapping": new_map}
            ).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        elif action == "search":
            query = str(data.get("query", "")).lower()
            mapping = get_session_mapping()
            filtered = {
                k: v for k, v in mapping.items() if query in k.lower() or query in v.lower()
            }
            res_body = json.dumps({"mapping": filtered, "count": len(filtered)}).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

        else:
            mapping = get_session_mapping()
            res_body = json.dumps({"mapping": mapping, "count": len(mapping)}).encode("utf-8")
            self._send_response(200, "application/json; charset=utf-8", res_body)

    def _handle_post_batch(self, data: dict[str, Any]) -> None:
        raw_input = data.get("input") or data.get("inputs") or data.get("input_paths")
        if not raw_input:
            self._send_error_json(400, "Missing required parameter: input")
            return

        if isinstance(raw_input, str):
            raw_inputs = [raw_input]
        elif isinstance(raw_input, list):
            raw_inputs = [str(x) for x in raw_input]
        else:
            self._send_error_json(400, "input parameter must be a string or list of strings")
            return

        recursive = bool(data.get("recursive", False))
        glob_pattern = str(data.get("glob", "*.log"))
        in_place = bool(data.get("in_place", False))
        backup_ext = data.get("backup_ext")
        mode_str = str(data.get("mode", "redact"))
        hash_key_val = data.get("hash_key")
        hash_key = str(hash_key_val).encode("utf-8") if hash_key_val is not None else None
        hash_length = int(data.get("hash_length", 8))
        detectors = data.get("detectors")
        allow_domains = data.get("allow_domains")
        allow_ips = data.get("allow_ips")
        json_keys = data.get("json_keys")
        parse_json = bool(data.get("parse_json", False))
        dry_run = bool(data.get("dry_run", False))
        output_param = data.get("output") or data.get("output_path")

        input_paths: list[Path] = []
        for item in raw_inputs:
            p = Path(item)
            if not p.exists():
                self._send_error_json(400, f"Input path does not exist: {p}")
                return
            if p.is_dir():
                if not recursive:
                    self._send_error_json(
                        400, f"{p} is a directory (use recursive option to process directories)"
                    )
                    return
                matching = sorted([f for f in p.rglob(glob_pattern) if f.is_file()])
                input_paths.extend(matching)
            else:
                input_paths.append(p)

        if not input_paths:
            self._send_error_json(400, f"No matching files found for pattern {glob_pattern!r}")
            return

        try:
            all_builtins = builtin_rules()
            all_kinds = {r.kind for r in all_builtins}
            if detectors is not None:
                enable = set(detectors)
                disable = all_kinds - enable
                rules = resolve_rules(disable=disable, enable=enable)
            else:
                rules = resolve_rules()
            mode_obj = build_mode(mode_str, hash_key=hash_key, hash_length=hash_length)
        except ValueError as err:
            self._send_error_json(400, str(err))
            return

        total_counts: dict[str, int] = {}
        processed_files: list[str] = []
        errors: list[str] = []

        out_dir: Path | None = None
        if output_param and not in_place:
            out_p = Path(output_param)
            if len(input_paths) > 1 or out_p.is_dir() or str(output_param).endswith(("/", "\\")):
                out_dir = out_p
                out_dir.mkdir(parents=True, exist_ok=True)
            else:
                out_p.parent.mkdir(parents=True, exist_ok=True)

        for f_path in input_paths:
            try:
                if in_place:
                    counts = _process_in_place(
                        f_path,
                        rules,
                        mode_obj,
                        backup_ext=backup_ext,
                        allow_domains=allow_domains,
                        allow_ips=allow_ips,
                        json_keys=json_keys,
                        parse_json=parse_json,
                        dry_run=dry_run,
                    )
                elif output_param:
                    dst_file = out_dir / f_path.name if out_dir is not None else Path(output_param)
                    if dry_run:
                        with open(f_path, encoding="utf-8") as src:
                            counts = anonymize_stream(
                                src,
                                None,
                                rules,
                                mode_obj,
                                allow_domains=allow_domains,
                                allow_ips=allow_ips,
                                json_keys=json_keys,
                                parse_json=parse_json,
                            )
                    else:
                        with (
                            open(f_path, encoding="utf-8") as src,
                            open(dst_file, "w", encoding="utf-8") as dst,
                        ):
                            counts = anonymize_stream(
                                src,
                                dst,
                                rules,
                                mode_obj,
                                allow_domains=allow_domains,
                                allow_ips=allow_ips,
                                json_keys=json_keys,
                                parse_json=parse_json,
                            )
                else:
                    # Dry run or count matches
                    with open(f_path, encoding="utf-8") as src:
                        counts = anonymize_stream(
                            src,
                            None,
                            rules,
                            mode_obj,
                            allow_domains=allow_domains,
                            allow_ips=allow_ips,
                            json_keys=json_keys,
                            parse_json=parse_json,
                        )
                for k, v in counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v
                processed_files.append(str(f_path))
            except Exception as exc:
                errors.append(f"{f_path}: {exc}")

        if hasattr(mode_obj, "get_mapping"):
            update_session_mapping(mode_obj.get_mapping())

        res_body = json.dumps(
            {
                "success": len(errors) == 0,
                "processed_files": processed_files,
                "files_count": len(processed_files),
                "counts": total_counts,
                "total": sum(total_counts.values()),
                "errors": errors,
            }
        ).encode("utf-8")
        self._send_response(200, "application/json; charset=utf-8", res_body)

    def _handle_post_config(self, data: dict[str, Any]) -> None:
        config_file_param = data.get("config_file") or data.get("path")
        if config_file_param:
            target_path = Path(config_file_param)
        else:
            cwd = Path.cwd()
            if (cwd / ".log-anonymizer.toml").is_file():
                target_path = cwd / ".log-anonymizer.toml"
            elif (cwd / "pyproject.toml").is_file():
                target_path = cwd / "pyproject.toml"
            else:
                target_path = cwd / ".log-anonymizer.toml"

        raw_toml = data.get("raw_toml")
        config_input = data.get("config")

        if raw_toml is not None:
            try:
                tomllib.loads(raw_toml)
            except Exception as err:
                self._send_error_json(400, f"Invalid TOML content: {err}")
                return
            toml_to_write = raw_toml
        else:
            if config_input is None:
                self._send_error_json(400, "Either raw_toml or config parameter is required")
                return
            if not isinstance(config_input, dict):
                self._send_error_json(400, "config parameter must be a JSON object dictionary")
                return

            if target_path.name == "pyproject.toml" and target_path.is_file():
                content = target_path.read_text(encoding="utf-8")
                section_toml = _dict_to_toml(config_input, table_header="tool.log-anonymizer")
                if "[tool.log-anonymizer]" in content:
                    pattern = r"\[tool\.log-anonymizer\][\s\S]*?(?=\n\[|\Z)"
                    toml_to_write = re.sub(pattern, section_toml.strip(), content)
                else:
                    toml_to_write = content.rstrip() + "\n\n" + section_toml
            else:
                toml_to_write = _dict_to_toml(config_input, table_header="tool.log-anonymizer")

        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(toml_to_write, encoding="utf-8")

        try:
            reloaded_config = _load_config_dict(str(target_path))
        except Exception:
            reloaded_config = {}

        res_body = json.dumps(
            {
                "success": True,
                "config_file": str(target_path),
                "config": reloaded_config,
                "raw_toml": toml_to_write,
            }
        ).encode("utf-8")
        self._send_response(200, "application/json; charset=utf-8", res_body)

    def _handle_post_custom_rules(self, data: dict[str, Any]) -> None:
        rule_toml = data.get("rule_toml") or data.get("toml_content") or data.get("content")
        if not rule_toml and "rules" in data and isinstance(data["rules"], list):
            rule_toml = _dict_to_toml({"rules": data["rules"]})

        if not rule_toml:
            self._send_error_json(400, "Missing required parameter: rule_toml")
            return

        try:
            toml_data = tomllib.loads(rule_toml)
        except Exception as err:
            self._send_error_json(400, f"Invalid TOML content: {err}")
            return

        raw_rules = toml_data.get("rules", [])
        if not isinstance(raw_rules, list):
            self._send_error_json(400, "TOML content must define a [[rules]] array")
            return

        parsed_rules = []
        compiled_rules: list[Rule] = []

        for raw in raw_rules:
            if not isinstance(raw, dict):
                continue
            missing = {"name", "pattern", "kind"} - raw.keys()
            if missing:
                self._send_error_json(400, f"Rule missing required keys: {sorted(missing)}")
                return
            name = str(raw["name"])
            kind = str(raw["kind"])
            pattern = str(raw["pattern"])
            try:
                detector = _compile_detector(pattern, kind)
            except re.error as r_err:
                self._send_error_json(400, f"Invalid regex pattern in rule {name!r}: {r_err}")
                return
            parsed_rules.append({"name": name, "kind": kind, "pattern": pattern})
            compiled_rules.append(Rule(name=name, kind=kind, detector=detector))

        test_text = data.get("test_text") or data.get("text")
        matches_info: list[dict[str, Any]] = []
        anonymized_text = ""

        if test_text is not None:
            mode_str = data.get("mode", "redact")
            try:
                mode_obj = build_mode(mode_str)
            except ValueError:
                mode_obj = build_mode("redact")
            lines = test_text.splitlines(keepends=True)
            out_lines: list[str] = []
            for line in lines:
                rewritten, matches = anonymize_line(line, compiled_rules, mode_obj)
                out_lines.append(rewritten)
                for m in matches:
                    matches_info.append(
                        {"start": m[0], "end": m[1], "kind": m[2], "matched_text": m[3]}
                    )
            anonymized_text = "".join(out_lines)

        saved_path = None
        save_path_str = data.get("save_path") or data.get("file_path")
        if save_path_str:
            p = Path(save_path_str)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(rule_toml, encoding="utf-8")
            saved_path = str(p)

        res_body = json.dumps(
            {
                "valid": True,
                "rules_count": len(parsed_rules),
                "rules": parsed_rules,
                "matches": matches_info,
                "anonymized_text": anonymized_text,
                "saved_path": saved_path,
            }
        ).encode("utf-8")
        self._send_response(200, "application/json; charset=utf-8", res_body)

    def _send_response(self, code: int, content_type: str, data: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_error_json(self, code: int, message: str) -> None:
        res_data = json.dumps({"error": message}).encode("utf-8")
        self._send_response(code, "application/json; charset=utf-8", res_data)


def create_server(host: str = "127.0.0.1", port: int = 8000) -> http.server.HTTPServer:
    """Create an HTTPServer instance bound to host and port."""
    server_address = (host, port)
    server_class = getattr(http.server, "ThreadingHTTPServer", http.server.HTTPServer)
    server = server_class(server_address, AnonymizerWebHandler)
    return server


def run_web_ui(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Run the Web UI server until interrupted."""
    server = create_server(host, port)
    print(f"Log Anonymizer Web UI running at http://{host}:{port}/")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


def run_ui_cli() -> None:
    """CLI entry point for log-anonymizer-ui executable script."""
    parser = argparse.ArgumentParser(
        prog="log-anonymizer-ui",
        description="Launch the interactive Web UI playground for log-anonymizer.",
    )
    parser.add_argument(
        "--host", default="127.0.0.1", help="Host address to bind (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=8000, help="Port number to bind (default: 8000)"
    )
    args = parser.parse_args()
    run_web_ui(host=args.host, port=args.port)


if __name__ == "__main__":
    run_ui_cli()
