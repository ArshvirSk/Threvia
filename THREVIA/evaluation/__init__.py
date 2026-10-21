"""Artifact-producing evaluation jobs for THREVIA.

Every module here writes ``artifacts/eval/*.json`` through
``common.io_utils.write_artifact``. The Flask API and React dashboard only
read those files; no evaluation number is typed into the UI.
"""
