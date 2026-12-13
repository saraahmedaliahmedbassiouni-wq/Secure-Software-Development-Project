"""AI-assisted security review agent for CyberRange pull requests.

The agent reviews only the lines changed in a PR, normalizes scanner output,
validates findings against code context, maps them to STRIDE, and writes
Markdown and JSON reports. It never modifies, commits or merges source code.
"""
