"""
Vulnerability scanner: LLM code analysis and coverage-guided fuzzing
working together to find memory-safety and logic bugs in source code.

The package name is historical (the first version targeted Gemma 4 on
Ollama). Any Ollama model or any OpenAI-compatible endpoint (Strata,
llama.cpp, vLLM, ...) can drive it.

See README.md for usage and ARCHITECTURE.md for the design.
"""

__version__ = "0.2.0"
