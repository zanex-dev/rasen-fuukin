"""TorchPicker dual-mode prospective intention compiler package."""

from __future__ import annotations

from .picker import (
    CompileReport,
    PICKER_L0_SHA256,
    PICKER_L0_SYSTEM_PROMPT,
    TorchPicker,
    derive_cancel_cues,
)
from .runner import (
    CallableCompilerRunner,
    CompilerRunnerError,
    CompilerRunnerProtocol,
    HttpOpenAICompatRunner,
    parse_json_object,
)

__all__ = [
    "CallableCompilerRunner",
    "CompileReport",
    "CompilerRunnerError",
    "CompilerRunnerProtocol",
    "HttpOpenAICompatRunner",
    "PICKER_L0_SHA256",
    "PICKER_L0_SYSTEM_PROMPT",
    "TorchPicker",
    "derive_cancel_cues",
    "parse_json_object",
]
