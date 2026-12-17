"""Errors that carry their identity instead of their wording.

A message composed where the error is raised fixes the language *there*. The
code that raises has no idea whether the person reading is running ``--lang es``,
and the code that prints has no way back from a finished English sentence to
what actually happened -- so a Spanish console ended up with a translated line
whose reason was in English, interpolated as an argument.

The text is also, in that arrangement, the error's **identity**: the only way for
a program to tell one refusal from another is to match on prose in one
particular language, which no caller should ever have to do.

So an error here carries a catalogue ``key`` and the ``arguments`` that fill it:

* whoever **prints** it picks the language -- ``exc.localised(t)``;
* whoever **handles** it matches on ``exc.key``, an identifier that never moves;
* the **data** -- a path, a specification, a port -- travels as an argument and
  is never translated; why a file could not be used is a refusal of its own
  (:func:`file_reason`), said in the reader's language too.

``str(exc)`` renders the English entry of the catalogue, so a library user who
never built a :class:`~.i18n.Translator` still gets a readable sentence, and the
English wording lives in exactly one place instead of two.

The field is called ``arguments`` and not ``args`` on purpose: ``BaseException``
owns ``args``, and assigning a mapping to it silently becomes a tuple of the
keys, throwing the values away.
"""

from __future__ import annotations

import errno
import json
from typing import Any, Dict

from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES

__all__ = ["NumberTooLongError", "TranslatableError", "expected", "file_reason", "load_json"]

#: The fallback renderer: the catalogue read in the default language. Built once,
#: because it is pure lookup and every ``str()`` of every error goes through it.
_ENGLISH = Translator(DEFAULT_LANGUAGE, MESSAGES)


class TranslatableError(Exception):
    """An exception identified by a catalogue key and the data that fills it."""

    def __init__(self, key: str, **arguments: Any) -> None:
        self.key = key
        self.arguments: Dict[str, Any] = arguments
        # BaseException.args keeps the key alone: it is the identity, and a repr
        # that shows it is more use than one that shows a rendered sentence.
        super().__init__(key)

    def localised(self, t: Translator) -> str:
        """The message in the language ``t`` was built for; an argument that is itself a
        refusal of this kind (the parser's, inside the web's) is said in that language too."""
        return t(self.key, **{name: value.localised(t) if isinstance(value, TranslatableError)
                              else value for name, value in self.arguments.items()})

    def __str__(self) -> str:
        return _ENGLISH(self.key, **self.arguments)


#: The operating-system errors a file the user names runs into, each said in the reader's
#: language; any other keeps the system's own words, in parentheses.
_ERRNO_KEYS = {
    errno.ENOENT: "err.file.not_found",
    errno.EISDIR: "err.file.is_a_directory",
    errno.ENOTDIR: "err.file.not_a_directory",
    # what creating the folders of a path meets when one of them is a file
    errno.EEXIST: "err.file.not_a_directory",
    errno.EACCES: "err.file.denied",
    errno.EPERM: "err.file.denied",
    errno.ENOSPC: "err.file.no_space",
    errno.EROFS: "err.file.read_only",
    errno.ENAMETOOLONG: "err.file.name_too_long",
    errno.ELOOP: "err.file.loop",
}


#: How many digits a whole number of an input file may have: room for anything this tool
#: writes (the public exponent of the largest RSA key a server may present included), and
#: below Python's own limit on converting long numbers (4300 digits), whose ``ValueError``
#: used to escape as a traceback or as Python's sentence (R21-01).
MAX_NUMBER_DIGITS = 4000


class NumberTooLongError(ValueError):
    """A whole number with more digits than any input of this tool holds."""


def _whole_number(text: str) -> int:
    if len(text.lstrip("-")) > MAX_NUMBER_DIGITS:
        raise NumberTooLongError(text[:20])
    return int(text)


def load_json(text: str) -> Any:
    """``json.loads`` for an input the user names: a whole number of more than
    :data:`MAX_NUMBER_DIGITS` digits raises :class:`NumberTooLongError` (a ``ValueError``, like
    every other way the text may fail to be JSON), which :func:`file_reason` says in words."""
    return json.loads(text, parse_int=_whole_number)


def file_reason(exc: BaseException) -> TranslatableError:
    """Why a file the user named could not be read or written, as a refusal of this tool:
    the common operating-system errors and a document that is not JSON, not text, nested
    beyond reason or holding a number too long to read, in the reader's language (rule 59);
    anything else in the system's own words, between parentheses after the tool's (rule 34).
    Never Python's ``[Errno 2] ...`` form, nor the name of an exception."""
    if isinstance(exc, OSError) and exc.errno in _ERRNO_KEYS:
        return TranslatableError(_ERRNO_KEYS[exc.errno])
    if isinstance(exc, json.JSONDecodeError):
        # where the document breaks is what helps; the decoder's own sentence is English
        return TranslatableError("err.file.not_json", line=exc.lineno, column=exc.colno)
    if isinstance(exc, UnicodeDecodeError):
        return TranslatableError("err.file.not_text")
    if isinstance(exc, RecursionError):
        return TranslatableError("err.file.too_deep")
    if isinstance(exc, (NumberTooLongError, OverflowError)):
        return TranslatableError("err.file.number_too_long")
    detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
    return (TranslatableError("err.file.other", detail=detail) if detail
            else TranslatableError("err.file.unknown"))


def expected(field: str) -> TranslatableError:
    """A field of an input file holds a value of a kind it never holds: ``field`` is its path
    in the document (data, never translated), and the sentence is the one every tool of the
    family says it with -- never the name of a Python type, nor the ``AttributeError`` the
    first lookup in it would raise (rule 59)."""
    return TranslatableError("err.file.expected", field=field)
