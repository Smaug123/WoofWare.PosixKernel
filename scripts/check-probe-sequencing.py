#!/usr/bin/env python3
"""Fail if a C probe leaves the order of its effectful calls to the compiler.

C leaves unspecified the order in which a call's arguments are evaluated (and
the expression naming the function), the operands of `+`, `==`, `|` and the
rest, an array subscript's array and index, the two sides of an assignment, an
initializer list's elements, and an atomic operation's operands. GCC on x86-64
evaluates a call's arguments right to left, and GCC on aarch64 and Clang left
to right, so a probe line such as

    printf("%s %s", rc(flock(a, LOCK_EX)), rc(flock(b, LOCK_EX)));

makes its two calls in a different order on each, and records a different
answer for the same kernel. The `probe-methodology` skill says more.

The check models a small part of C, the part the probes are written in, and
refuses the rest. For every `.c` file under the directory given, Clang parses
it (`clang -fsyntax-only -Xclang -ast-dump=json`, defining no macro but those
of an extra build the list below names), and the check reads every function
defined in a file under that directory: the probe's and its own headers', not
the system's (a call of one of those is a call like any other). Every
expression and statement in them must be of a kind DIALECT names, which says
how it evaluates its parts:

  * a leaf evaluates none: a constant, a name, `break`, `continue`, `goto`;
  * a wrapper evaluates its one part: parentheses, a cast, a member, a unary
    operator, a compound literal, `va_arg`;
  * a site evaluates its parts in an unspecified order: a call (the function
    and its arguments), a binary operator, an assignment, a subscript, an
    initializer list, an atomic operation, `offsetof`'s subscripts, and an
    `asm` statement's operands;
  * a sequenced one evaluates its parts one after another, or only one of
    them: `&&`, `||`, `,`, `?:`, `_Generic` (only the association it
    selects), a statement expression, a declaration, and the other statements;
  * an unevaluated one evaluates no part: `sizeof`, `_Alignof`,
    `__builtin_object_size`, a type, an attribute.

It reports, as outside that C:

  * any other kind (a block, `__builtin_choose_expr`, `?:` with its middle
    operand left out, `__real__`, a label's address, and every kind the probes
    do not use);
  * an expression of a vector type, whose `?:` evaluates both arms;
  * a `break`, `continue`, `goto`, `return` or `asm` statement inside a
    statement expression, which may leave the expression part-way, or write
    what it is given;
  * a variable its own initializer evaluates, whose elements C stores in an
    unspecified order;
  * an attribute of a declaration in a file under the directory, but those
    ATTRIBUTES names: so an `__asm__` name other than a `register` variable's
    register, through which a call of one function, or a write of one
    variable, may reach another;
  * what Clang warns of: an initializer that another overrides, which Clang
    leaves out of the tree the check reads (and C leaves unspecified whether
    it is evaluated), and any variable-length array, whose size the tree gives
    only as text, or not at all;
  * in a `.c` or `.h` file under the directory, a preprocessing directive but
    those DIRECTIVES names (not `#line` or a line marker, which may move what
    follows into a system header, whose warnings Clang keeps to itself), a
    pragma but those PRAGMAS names, which may silence those warnings, and
    `_Pragma`.

A probe that needs more C teaches the check the kind, and what it evaluates.

Within that C, the rule is deliberately coarse, so that what it passes is
plainly safe. Each operand of a site is one of:

  * inert: it reads nothing that anything else could change. Constants,
    `sizeof`, an address, a call to one of VALUE_FUNCTIONS (which compute from
    their arguments' values alone) of inert arguments, and a read of one of the
    function's private variables: its parameters and automatic locals, none
    `volatile` nor reached through a `volatile` member, that it only reads and
    writes. Every mention of one, through parentheses and `.` members, is read
    for its value or is what an assignment, increment or decrement writes; any
    other mention (`&`, an array's decay, an `asm` operand, which an "m"
    constraint gives the address of, `__extension__`, `_Generic`) makes it
    shared. Only the function's own statements can reach a private variable.
  * a reader: it reads something else (a global or static, memory through a
    pointer or a subscript, a local that is not private, errno), calls one of
    READER_FUNCTIONS, which change nothing, or makes one of ATOMIC_LOADS, the
    atomic loads that answer a value. Any mention of a variable reads it, but
    for its address, an array's decay, and what a plain `=` stores to, through
    parentheses and `.` members, whatever else wraps it.
  * active: it makes any other call (to the functions declared under the
    probes' directory too, whatever their bodies do and whatever they are
    named), assigns, increments or decrements anything but a private
    variable, makes any other atomic operation, takes a `va_arg`, or is a
    statement expression or a compound literal not read for its value at once
    (which writes storage that its address, kept from an earlier pass, may
    reach).

A site is reported if two of its operands are active, or one is active and
another a reader, or one writes a private variable another uses. Otherwise at
most one operand changes anything but private variables, the others only read,
and no operand uses a private variable another writes, so no operand can see
whether it ran before or after another. (A call that does not return, as
`longjmp` or `exit` does, leaves the value of a private variable written
beside it indeterminate or unseen, as it does any non-`volatile` local.)

An assignment, increment or decrement also stores, after its operands' values
are computed: it is reported, too, if an operand itself assigns, increments or
decrements what it stores to, as in `i = i++` or `a[a[0]++]++`. A call's writes
are done before it returns, so only those an operand makes itself count; and
when it stores through a pointer, any of them to anything but a private
variable does.

This reports much that is harmless, such as a call beside a read of a table
the call cannot change; giving each operand its own statement fixes those as
it fixes the rest. What it does not see, accepted deliberately:

  * A probe written to get past it. The check guards against mistakes, not
    evasion: it reads directives and pragmas line by line, so one after a
    comment on its line, say, is not seen.
  * Two reads, neither active, of what a signal handler or another thread
    changes: a signal may arrive between any two statements, so ordering the
    reads would not make the probe deterministic.
  * Two results of one formatter that returns a single static buffer: the
    calls are ordered, but both results are the same storage.
  * A pointer read beside a call that ends the life of what it points to, such
    as `fclose(f)` beside `(uintptr_t)f`: C makes the pointer's value
    indeterminate, but the check reads it as any private variable.
  * A function another library replaces when the probe runs, as
    `LD_PRELOAD` or a Darwin interposer's `__DATA,__interpose` table does: the
    check trusts READER_FUNCTIONS and VALUE_FUNCTIONS by name.
  * Code that Clang does not parse for this platform: the other branch of an
    `#ifdef __APPLE__`, and the probes that only the other platform builds.
    Those are checked where they parse, so the check runs for both.
  * Code that only a build defining a macro compiles, unless the list names
    that build.

Clang parses a probe only with its platform's headers. The platform checked is
the one the Clang given with `--clang` compiles for, whatever it runs on. The
list given with `--builds` names, under "linux" and "darwin", the probes that
only that platform builds, as paths relative to the probes directory. For the
platform checked, it reports a probe it cannot parse that is not listed for
the other platform, and a probe listed for the other platform that it can
parse, so that the list stays exactly the probes it excuses. Under "defines"
it names, for a probe, each macro one of its documented builds defines, as
`NAME` or `NAME=value`: where the probe is built, the check also parses it
with each, and reports what that build cannot parse.

Each reported site is fixed by giving its operands their own statements, each
value in a local, from the first operand that is not inert or uses a private
variable another writes, through the last that is active or writes one, in
the order the source reads: the order in which the compilers that made the
committed recordings evaluated a call's arguments. An assignment's value goes
first, as Clang evaluates it; GCC evaluates where a plain `=` stores before
its value, so check that the value cannot change where it stores.

It exits 1 on a problem, and 2 on a usage error: no `.c` files, a list that
is not a JSON object of exactly "linux", "darwin" and "defines" (the first
two lists of distinct paths to `.c` files under the probes directory spelled
as the check finds them, the last an object from such paths to lists of
distinct macros), or a Clang that does not run or compiles for neither.

Usage:  check-probe-sequencing.py [--clang <clang>] --builds <list.json> <probes-dir>
"""

import argparse
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from enum import Enum
from functools import cache
from pathlib import Path
from typing import Any

# A node of Clang's JSON tree.
type Node = dict[str, Any]
# A variable, as the `id` Clang gives its declaration.
type VarId = str
# INERT, READER or ACTIVE.
type Level = int
# A report: the file, the line, and what is wrong there.
type Finding = tuple[str, int, str]
# A node's place in the tree: the node, its parent's place, and its index among its parent's
# children; None above the function.
type Parent = tuple[Node, Parent, int] | None
# The list of builds: the paths each platform alone builds, and the macros of each extra build.
type Builds = tuple[dict[str, set[str]], dict[str, list[str]]]

# Calls that compute a value from their arguments' values alone, reading no memory and changing
# nothing; and errno's address, which is fixed for the thread.
VALUE_FUNCTIONS = frozenset(
    {
        "htons", "ntohs", "htonl", "ntohl", "__bswap_16", "__bswap_32", "__bswap_64", "__builtin_bswap16",
        "__builtin_bswap32", "__builtin_bswap64", "__uint16_identity", "__uint32_identity", "__uint64_identity",
        "_OSSwapInt16", "_OSSwapInt32", "_OSSwapInt64", "abs", "labs", "llabs", "__builtin_expect",
        "gnu_dev_major", "gnu_dev_minor", "gnu_dev_makedev", "__sigbits",
        "__errno_location", "__error",
    }
)
# The atomic operations that read and change nothing. `__atomic_load`, which writes its second
# argument, is not one.
ATOMIC_LOADS = frozenset({"__c11_atomic_load", "__atomic_load_n"})
# Calls that read memory or the process's state, and change nothing.
READER_FUNCTIONS = frozenset(
    {
        "strlen", "strcmp", "strncmp", "memcmp", "strchr", "strrchr", "strstr",
        "getuid", "geteuid", "getgid", "getegid", "getpid", "getppid",
    }
)

ASSIGNMENTS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="})

sys.setrecursionlimit(100000)


class Role(Enum):
    """How an expression or statement evaluates its parts."""

    LEAF = "evaluates no part"
    WRAPPER = "evaluates its one part"
    SITE = "evaluates its parts in an unspecified order"
    SEQUENCED = "evaluates its parts one after another, or only one of them"
    UNEVALUATED = "evaluates none of its parts"


# The C the check models: each kind of expression, statement and declaration a function may
# hold, and how it evaluates its parts. A `BinaryOperator` is a site but for SEQUENCING_OPERATORS;
# a `UnaryOperator` is modelled only for UNARY_OPERATORS; a call of one of UNEVALUATED_ARGUMENTS
# evaluates none of its parts; and a `_Generic`'s association, which Clang gives no kind, is
# sequenced (its type, and the expression it selects).
DIALECT: dict[str, Role] = {
    "IntegerLiteral": Role.LEAF,
    "CharacterLiteral": Role.LEAF,
    "FloatingLiteral": Role.LEAF,
    "StringLiteral": Role.LEAF,
    "PredefinedExpr": Role.LEAF,
    "DeclRefExpr": Role.LEAF,
    "ImplicitValueInitExpr": Role.LEAF,
    "BreakStmt": Role.LEAF,
    "ContinueStmt": Role.LEAF,
    "GotoStmt": Role.LEAF,
    "NullStmt": Role.LEAF,
    "ParenExpr": Role.WRAPPER,
    "ImplicitCastExpr": Role.WRAPPER,
    "CStyleCastExpr": Role.WRAPPER,
    "ConstantExpr": Role.WRAPPER,
    "MemberExpr": Role.WRAPPER,
    "UnaryOperator": Role.WRAPPER,
    "CompoundLiteralExpr": Role.WRAPPER,
    # `va_arg`, which evaluates its list, and moves it on.
    "VAArgExpr": Role.WRAPPER,
    # A struct a call answers, whose member is read: the call.
    "ExprWithCleanups": Role.WRAPPER,
    "MaterializeTemporaryExpr": Role.WRAPPER,
    "CallExpr": Role.SITE,
    "BinaryOperator": Role.SITE,
    "CompoundAssignOperator": Role.SITE,
    "ArraySubscriptExpr": Role.SITE,
    "InitListExpr": Role.SITE,
    "AtomicExpr": Role.SITE,
    "OffsetOfExpr": Role.SITE,
    "GCCAsmStmt": Role.SITE,
    "ConditionalOperator": Role.SEQUENCED,
    "GenericSelectionExpr": Role.SEQUENCED,
    "StmtExpr": Role.SEQUENCED,
    "CompoundStmt": Role.SEQUENCED,
    "DeclStmt": Role.SEQUENCED,
    "VarDecl": Role.SEQUENCED,
    "IfStmt": Role.SEQUENCED,
    "ForStmt": Role.SEQUENCED,
    "WhileStmt": Role.SEQUENCED,
    "DoStmt": Role.SEQUENCED,
    "SwitchStmt": Role.SEQUENCED,
    "CaseStmt": Role.SEQUENCED,
    "DefaultStmt": Role.SEQUENCED,
    "LabelStmt": Role.SEQUENCED,
    "ReturnStmt": Role.SEQUENCED,
    "UnaryExprOrTypeTraitExpr": Role.UNEVALUATED,
    # A declaration in a function of a parameter, a type, or another function.
    "ParmVarDecl": Role.UNEVALUATED,
    "FunctionDecl": Role.UNEVALUATED,
    "RecordDecl": Role.UNEVALUATED,
    "FieldDecl": Role.UNEVALUATED,
    "IndirectFieldDecl": Role.UNEVALUATED,
    "EnumDecl": Role.UNEVALUATED,
    "EnumConstantDecl": Role.UNEVALUATED,
    "TypedefDecl": Role.UNEVALUATED,
}
UNARY_OPERATORS = frozenset({"+", "-", "!", "~", "*", "&", "++", "--", "__extension__"})
SEQUENCING_OPERATORS = frozenset({"&&", "||", ","})
# Builtins whose arguments are not evaluated. Darwin's fortified string functions repeat their
# destination, side effects and all, in a `__builtin_object_size` argument.
# (`__builtin_dynamic_object_size` may evaluate its pointer when the program runs.)
UNEVALUATED_ARGUMENTS = frozenset({"__builtin_object_size", "__builtin_constant_p"})
# The attributes a declaration under the probes' directory may carry: none that names another
# symbol for it, through which a call of one function, or a write of one variable, may reach
# another. An `__asm__` name is admitted only as the register a `register` variable lives in.
ATTRIBUTES = frozenset(
    {
        "BuiltinAttr", "NoThrowAttr", "FormatAttr", "ConstAttr", "AlignedAttr", "C11NoReturnAttr", "UnusedAttr",
        "TransparentUnionAttr",
        # An interposer's table, which dyld reads at run time, as the next paragraph says.
        "UsedAttr", "SectionAttr",
    }
)
# The preprocessing directives a file under the probes' directory may hold. Not `#line`, nor a
# line marker, which may move the lines after it into a system header, whose warnings Clang
# keeps to itself.
DIRECTIVES = frozenset({"include", "define", "undef", "if", "ifdef", "ifndef", "elif", "else", "endif", "error", "pragma"})
# The pragma lines it may hold, as written there with runs of whitespace made one space: no other,
# which may silence what Clang warns of, or make a header a system header.
PRAGMAS = frozenset({'#pragma clang diagnostic ignored "-Wdeprecated-declarations"'})
# The statements that, inside a statement expression, may leave it part-way or write what they
# are given, with how the source spells them.
ESCAPES = {"BreakStmt": "break", "ContinueStmt": "continue", "GotoStmt": "goto", "ReturnStmt": "return", "GCCAsmStmt": "asm"}


def role(node: Node) -> Role | str:
    """How a node of a function evaluates its parts, or, for one outside the C the check models,
    what it is."""
    kind: str = node.get("kind", "")
    opcode = node.get("opcode")
    if not kind:
        return Role.SEQUENCED if "associationKind" in node else "a node Clang gives no kind"
    if kind.endswith("Type") or kind.endswith("Attr"):
        # A type or an attribute.
        return Role.UNEVALUATED
    if kind == "BinaryOperator" and opcode in SEQUENCING_OPERATORS:
        return Role.SEQUENCED
    if kind == "UnaryOperator" and opcode not in UNARY_OPERATORS:
        return f"a unary `{opcode}`"
    if kind == "CallExpr" and callee_name(node) in UNEVALUATED_ARGUMENTS:
        return Role.UNEVALUATED
    return DIALECT.get(kind, f"a Clang `{kind}`")


def kids(node: Node) -> list[Node]:
    """A node's children: those Clang gives, without the empty ones that stand for a part left out
    (as a `for`'s), and a partly initialized array's elements, which it puts in `array_filler`
    after the template it fills the uninitialized ones from, which is not one of them."""
    filler: list[Node] = node.get("array_filler", [])
    if filler and filler[0].get("kind") == "ImplicitValueInitExpr":
        filler = filler[1:]
    inner: list[Node] = node.get("inner", [])
    return [child for child in inner + filler if child]


def evaluated_kids(node: Node) -> list[Node]:
    """The parts evaluating a node evaluates: none for one outside the C the check models."""
    how = role(node)
    if how in (Role.LEAF, Role.UNEVALUATED) or isinstance(how, str):
        return []
    if node.get("kind") == "GenericSelectionExpr":
        return [child for child in kids(node) if child.get("selected")]
    return kids(node)


def outside(node: Node, in_statement_expression: bool) -> str | None:
    """What a node of a function is, if it is outside the C the check models; else None."""
    how = role(node)
    kind = node.get("kind", "")
    if isinstance(how, str):
        return how
    if is_vector(node):
        return "an expression of vector type"
    if in_statement_expression and kind in ESCAPES:
        return f"`{ESCAPES[kind]}` inside a statement expression"
    if kind == "VarDecl" and any(mentions(child, node.get("id")) for child in evaluated_kids(node)):
        return "a variable its own initializer evaluates"
    assert how is not Role.WRAPPER or len(evaluated_kids(node)) <= 1, f"Clang gave a `{kind}` of more than one part"
    return None


def type_spellings(node: Node) -> list[str]:
    """How Clang spells an expression's or a declaration's type, and the type it names; without
    the place an anonymous struct, union or enum is declared, whose file name could be anything."""
    t = node.get("type", {})
    return [UNNAMED.sub("", t.get(key, "")) for key in ("qualType", "desugaredQualType")]


UNNAMED = re.compile(r"\((?:unnamed|anonymous) (?:struct |union |enum )?at [^()]*\)")
VECTOR = re.compile(r"\b(?:ext_vector_type|__vector_size__|vector_size|neon_vector_type|neon_polyvector_type)\(")


def attribute_outside(attribute: Node, declaration: Node) -> str | None:
    """What an attribute of a declaration under the probes' directory is, if it is outside the C
    the check models; else None."""
    kind = attribute.get("kind", "")
    if kind in ATTRIBUTES:
        return None
    if kind == "AsmLabelAttr" and declaration.get("kind") == "VarDecl" and declaration.get("storageClass") == "register":
        return None
    return f"a Clang `{kind}`"


def mentions(node: Node, variable_id: VarId | None) -> bool:
    """Whether evaluating `node` names the variable declared as `variable_id` (not as `sizeof`'s
    operand, say)."""
    if node.get("kind") == "DeclRefExpr" and node.get("referencedDecl", {}).get("id") == variable_id:
        return True
    return any(mentions(child, variable_id) for child in evaluated_kids(node))


def is_vector(node: Node) -> bool:
    """Whether an expression's or a declaration's type is a vector (`ext_vector_type`,
    `vector_size`, Neon's)."""
    return any(VECTOR.search(spelling) for spelling in type_spellings(node))


def callee_name(call: Node) -> str | None:
    """The name a call's callee expression refers to, or None for a call through a pointer value."""
    node = kids(call)[0] if kids(call) else {}
    while True:
        kind = node.get("kind")
        if kind == "DeclRefExpr":
            decl = node.get("referencedDecl", {})
            return decl.get("name") if decl.get("kind") == "FunctionDecl" else None
        if kind in ("ImplicitCastExpr", "ParenExpr") and kids(node):
            node = kids(node)[0]
        else:
            return None


INERT, READER, ACTIVE = 0, 1, 2


def variable(node: Node) -> VarId | None:
    """The variable an lvalue names, through parentheses and `.` members; else None."""
    while True:
        kind = node.get("kind")
        if kind == "ParenExpr" and kids(node):
            node = kids(node)[0]
        elif kind == "MemberExpr" and not node.get("isArrow") and kids(node):
            node = kids(node)[0]
        elif kind == "DeclRefExpr":
            decl = node.get("referencedDecl", {})
            return decl.get("id") if decl.get("kind") in ("VarDecl", "ParmVarDecl") else None
        else:
            return None


def stored_variable(node: Node) -> VarId | None:
    """The variable an lvalue stores into: through parentheses, `.` members and an array's (not a
    pointer's) subscripts; else None, for memory reached through a pointer."""
    while True:
        kind = node.get("kind")
        if kind in ("ParenExpr", "MemberExpr") and not node.get("isArrow") and kids(node):
            node = kids(node)[0]
        elif kind == "ArraySubscriptExpr" and kids(node):
            arrays = [k for k in kids(node) if k.get("kind") == "ImplicitCastExpr" and k.get("castKind") == "ArrayToPointerDecay"]
            if not arrays or not kids(arrays[0]):
                return None
            node = kids(arrays[0])[0]
        else:
            return variable(node)


def private_variables(function: Node) -> frozenset[VarId]:
    """A function's parameters and automatic locals that it only reads and writes: every mention of
    one, through parentheses and `.` members, is read for its value or is what an assignment,
    increment or decrement writes. Any other mention, such as `&`, an array's decay, an `asm`
    operand, or a wrapper Clang adds, may let something else reach it."""
    declared, shared = set(), set()

    def visit(node: Node, parent: Parent, index: int) -> None:
        kind = node.get("kind")
        if (
            "id" in node
            and (kind == "ParmVarDecl" or (kind == "VarDecl" and node.get("storageClass") not in ("static", "extern")))
            and not is_volatile(node)
        ):
            declared.add(node["id"])
        if kind == "DeclRefExpr":
            decl = node.get("referencedDecl", {})
            if decl.get("kind") in ("VarDecl", "ParmVarDecl") and not plain_mention(parent, index):
                shared.add(decl.get("id"))
        for i, child in enumerate(kids(node)):
            visit(child, (node, parent, index), i)

    visit(function, None, 0)
    return frozenset(declared - shared)


def is_volatile(decl: Node) -> bool:
    """Whether a declaration's (or an expression's) type is `volatile`, whose value a `longjmp` back
    past a write keeps."""
    return any(re.search(r"\bvolatile\b", spelling) for spelling in type_spellings(decl))


def plain_mention(parent: Parent, index: int) -> bool:
    """Whether a variable mentioned as child `index` of `parent` is only read for its value or written
    by an assignment, increment or decrement, through parentheses and `.` members.
    `parent` is `(node, its parent, its index)`, back to the function, which is `(function, None, 0)`."""
    while parent is not None:
        node, grand, node_index = parent
        kind = node.get("kind")
        if kind == "ParenExpr" or (kind == "MemberExpr" and not node.get("isArrow") and not is_volatile(node)):
            parent, index = grand, node_index
            continue
        if kind == "ImplicitCastExpr" and node.get("castKind") == "LValueToRValue":
            return True
        if kind in ("BinaryOperator", "CompoundAssignOperator") and node.get("opcode") in ASSIGNMENTS:
            return index == 0
        if kind == "UnaryOperator" and node.get("opcode") in ("++", "--"):
            return True
        return False
    return False


class Operand:
    """What evaluating one operand does: its level, and the private variables it writes and reads."""

    def __init__(self) -> None:
        self.level: Level = INERT
        self.writes: set[VarId] = set()
        self.reads: set[VarId] = set()
        # What it assigns, increments or decrements other than private variables: each the variable
        # that holds it, or None for memory reached through a pointer.
        self.stores: set[VarId | None] = set()

    def at_least(self, level: Level) -> None:
        self.level = max(self.level, level)


def classify(node: Node, private: frozenset[VarId], own: frozenset[str], operand: Operand, address: bool = False) -> None:
    """Add to `operand` what evaluating `node`, of the C the check models, does. `own` is the names
    of the functions the probe declares, which are calls like any other whatever their names.
    `address` is whether `node` is used only for its address or as what a plain `=` stores to,
    through parentheses and `.` members; any other lvalue evaluated is read."""
    kind = node.get("kind")
    opcode = node.get("opcode")
    if role(node) is Role.UNEVALUATED:
        return
    if node.get("valueCategory") == "lvalue" and not address:
        target = variable(node)
        if target in private:
            operand.reads.add(target)
        else:
            operand.at_least(READER)
    if kind == "CallExpr":
        name = callee_name(node)
        if name in own:
            operand.at_least(ACTIVE)
        elif name in READER_FUNCTIONS:
            operand.at_least(READER)
        elif name not in VALUE_FUNCTIONS:
            operand.at_least(ACTIVE)
    elif kind == "AtomicExpr":
        operand.at_least(READER if node.get("name") in ATOMIC_LOADS else ACTIVE)
    elif (
        kind == "ImplicitCastExpr"
        and node.get("castKind") == "LValueToRValue"
        and kids(node)[0].get("kind") == "CompoundLiteralExpr"
    ):
        # A compound literal read for its value at once: nothing but it reaches its storage.
        operand.at_least(READER)
        for child in evaluated_kids(kids(node)[0]):
            classify(child, private, own, operand)
        return
    elif kind in ("StmtExpr", "VAArgExpr") or (kind == "CompoundLiteralExpr" and node.get("valueCategory") == "lvalue"):
        # A compound literal used otherwise writes storage that a pointer kept from an earlier
        # evaluation of it may reach. (One Clang makes as a prvalue, for an argument of a
        # transparent union, has no storage anything can reach.)
        operand.at_least(ACTIVE)
    elif (kind in ("BinaryOperator", "CompoundAssignOperator") and opcode in ASSIGNMENTS) or (
        kind == "UnaryOperator" and opcode in ("++", "--")
    ):
        # A write of a private variable changes nothing another operand can see but that
        # variable, which `problem` pairs on its own.
        target = variable(kids(node)[0])
        if target in private:
            operand.writes.add(target)
        else:
            operand.at_least(ACTIVE)
            operand.stores.add(stored_variable(kids(node)[0]))
    for child in evaluated_kids(node):
        classify(child, private, own, operand, address_of_child(node, address))


def address_of_child(node: Node, address: bool) -> bool:
    """Whether a child of `node` is used only for its address, or is what a plain `=` stores to,
    given whether `node` is. (A nested `=`'s target need not be: the operand writes it.)"""
    kind = node.get("kind")
    if kind == "UnaryOperator" and node.get("opcode") == "&":
        return True
    if kind == "ImplicitCastExpr" and node.get("castKind") == "ArrayToPointerDecay":
        return True
    if kind == "ParenExpr" or (kind == "MemberExpr" and not node.get("isArrow")):
        return address
    return False


def problem(operands: list[Operand]) -> str | None:
    """Why a site's operands may depend on their order, or None."""
    active = [i for i, o in enumerate(operands) if o.level == ACTIVE]
    readers = [i for i, o in enumerate(operands) if o.level == READER]
    if len(active) >= 2:
        return f"numbers {active[0] + 1} and {active[1] + 1} both call or write"
    if active and readers:
        first, second = sorted((active[0], readers[0]))
        return f"numbers {first + 1} and {second + 1}: one calls or writes, and the other reads what that may change"
    # Only an operand that writes is paired: Clang spells a sparse initializer out element by
    # element, so pairing every two would be quadratic in its length.
    for i in [i for i, o in enumerate(operands) if o.writes]:
        for j, user in enumerate(operands):
            if i != j and operands[i].writes & (user.reads | user.writes):
                first, second = sorted((i, j))
                return f"numbers {first + 1} and {second + 1}: one writes a variable the other uses"
    return None


def store_problem(target: VarId | None, operands: list[Operand], private: frozenset[VarId]) -> str | None:
    """Why an assignment's (or increment's or decrement's) store to `target` (a variable, or None
    for memory through a pointer) is unsequenced with a write in its operands, or None. Its
    operands' values are computed before it stores, and a call's writes are done before the call
    returns, so only an operand's own assignments, increments and decrements can be."""
    for i, operand in enumerate(operands):
        if target in private:
            clash = target in operand.writes
        elif target is not None:
            clash = target in operand.stores or None in operand.stores
        else:
            clash = bool(operand.stores)
        if clash:
            return f"number {i + 1} writes what it stores to"
    return None


class Location:
    """Clang's JSON gives a location's file and line only where they change, so they are tracked in walk order."""

    def __init__(self) -> None:
        self.file: str | None = None
        self.line: int | None = None

    def see(self, loc: Node | None) -> None:
        if not loc:
            return
        for key in ("spellingLoc", "expansionLoc"):
            if key in loc:
                self.see(loc[key])
        if "file" in loc:
            self.file = loc["file"]
        if "line" in loc:
            self.line = loc["line"]

    def visit(self, node: Node) -> tuple[str | None, int | None]:
        """Advance past a node's locations; answer where it begins."""
        self.see(node.get("loc"))
        span = node.get("range", {})
        self.see(span.get("begin"))
        here = (self.file, self.line)
        self.see(span.get("end"))
        return here


@cache
def under(file: str | None, root: Path) -> bool:
    """Whether a file Clang names is under `root`, the probes' directory. Asked of every node, so
    remembered: resolving a path reads the filesystem."""
    return file is not None and Path(file).resolve().is_relative_to(root.resolve())


def own_functions(ast: Node, root: Path) -> frozenset[str]:
    """The names of the functions declared in a file under `root`, the probes' directory: the
    probe itself or a header of its own, not the system's (nor a builtin Clang declares
    implicitly where it is first used). None of them need be the system's function of that name."""
    location = Location()
    names: set[str] = set()

    def walk(node: Node) -> None:
        here = location.visit(node)
        if node.get("kind") == "FunctionDecl" and not node.get("isImplicit") and under(here[0], root):
            names.add(node["name"])
        for child in kids(node):
            walk(child)

    walk(ast)
    return frozenset(names)


def describe(node: Node) -> str:
    """What a site's operands are, for its report."""
    kind = node.get("kind")
    opcode = node.get("opcode")
    if kind == "CallExpr":
        return "the function and arguments of a call"
    if kind in ("BinaryOperator", "CompoundAssignOperator") and opcode in ASSIGNMENTS:
        return f"the two sides of `{opcode}`"
    if kind == "BinaryOperator":
        return f"the operands of `{opcode}`"
    if kind == "ArraySubscriptExpr":
        return "the array and index of a subscript"
    if kind == "InitListExpr":
        return "the elements of an initializer list"
    if kind == "AtomicExpr":
        return "the operands of an atomic operation"
    if kind == "OffsetOfExpr":
        return "the subscripts of an `offsetof`"
    assert kind == "GCCAsmStmt", f"a site of kind {kind} has no description"
    return "the operands of an `asm` statement"


def findings(ast: Node, root: Path) -> list[Finding]:
    """What is wrong in the functions defined in files under `root`, the probes' directory."""
    own = own_functions(ast, root)
    location = Location()
    found: set[Finding] = set()

    def check(node: Node, file: str, line: int, private: frozenset[VarId], in_statement_expression: bool) -> list[Node]:
        """Report what is wrong with one evaluated node of a function; answer the parts it evaluates."""
        why_outside = outside(node, in_statement_expression)
        if why_outside is not None:
            found.add((file, line, f"{why_outside}, which is outside the C the check models"))
            return []
        kind = node.get("kind")
        operands = evaluated_kids(node)
        if role(node) is Role.SITE and len(operands) >= 2:
            sides = []
            for index, operand in enumerate(operands):
                side = Operand()
                # A compound assignment reads its target, as any lvalue evaluated is read.
                plain_target = index == 0 and kind == "BinaryOperator" and node.get("opcode") == "="
                classify(operand, private, own, side, plain_target)
                sides.append(side)
            why = problem(sides)
            if why is None and kind in ("BinaryOperator", "CompoundAssignOperator") and node.get("opcode") in ASSIGNMENTS:
                why = store_problem(stored_variable(operands[0]), sides, private)
            if why is not None:
                found.add((file, line, f"{describe(node)} are evaluated in an unspecified order: {why}"))
        elif kind == "UnaryOperator" and node.get("opcode") in ("++", "--"):
            stored = kids(node)[0]
            side = Operand()
            classify(stored, private, own, side)
            if store_problem(stored_variable(stored), [side], private) is not None:
                found.add((file, line, f"a `{node['opcode']}` stores to what its operand writes, unsequenced"))
        return operands

    def walk(node: Node, function: frozenset[VarId] | None, evaluated: bool, in_statement_expression: bool) -> None:
        """`function` is the private variables of the function `node` is in, if it is defined
        under `root`; else None. Every node is walked, for the locations Clang gives only where
        they change."""
        here = location.visit(node)
        if function is None and under(here[0], root):
            # File-scope code is held to the C the check models, as a function's is.
            how = role(node)
            what = how if isinstance(how, str) else ("an expression of vector type" if is_vector(node) else None)
            if what is not None:
                assert here[1] is not None
                found.add((os.path.normpath(str(here[0])), here[1], f"{what}, which is outside the C the check models"))
        if under(here[0], root):
            for attribute in kids(node):
                why = attribute_outside(attribute, node) if attribute.get("kind", "").endswith("Attr") else None
                if why is not None:
                    assert here[0] is not None and here[1] is not None
                    found.add((os.path.normpath(here[0]), here[1], f"{why}, which is outside the C the check models"))
        parts: list[Node] = []
        if function is None:
            if node.get("kind") == "FunctionDecl" and under(here[0], root) and any(k.get("kind") == "CompoundStmt" for k in kids(node)):
                function = private_variables(node)
                parts = kids(node)
        elif evaluated:
            file, line = here
            assert file is not None and line is not None, "Clang gave no location for a node of a function"
            parts = check(node, os.path.normpath(file), line, function, in_statement_expression)
        inner = in_statement_expression or node.get("kind") == "StmtExpr"
        evaluated_parts = {id(part) for part in parts}
        for child in kids(node):
            walk(child, function, id(child) in evaluated_parts, inner)

    walk(ast, None, False, False)
    return sorted(found)


def target_platform(clang: str) -> str | None:
    """Answer which of PLATFORMS `clang` compiles for, by the macros it predefines, which are what
    a probe's own `#ifdef`s ask; None if it is neither, or does not run."""
    try:
        result = subprocess.run([clang, "-dM", "-E", "-x", "c", os.devnull], capture_output=True, text=True)
    except OSError:
        return None
    if result.returncode != 0:
        return None
    macros = {line.split()[1] for line in result.stdout.splitlines() if line.startswith("#define ")}
    targets = [platform for macro, platform in (("__linux__", "linux"), ("__APPLE__", "darwin")) if macro in macros]
    return targets[0] if len(targets) == 1 else None


def scan(clang: str, path: Path, root: Path, define: str | None = None) -> list[Finding] | str:
    """Answer the findings of one build of one file, or Clang's first error if it cannot parse it. `root` is the probes' directory. `define` is a macro the build defines, as
    `NAME` or `NAME=value`."""
    extra = [] if define is None else [f"-D{define}"]
    result = subprocess.run(
        [
            clang,
            "-fsyntax-only",
            *(f"-W{w}" for w in CLANG_WARNINGS),
            *extra,
            "-Xclang",
            "-ast-dump=json",
            str(path),
        ],
        capture_output=True,
    )
    stderr = result.stderr.decode(errors="replace").splitlines()
    if result.returncode != 0:
        return next((line.strip() for line in stderr if "error" in line), "(no error message)")
    ast = json.loads(result.stdout)
    warned: set[Finding] = set()
    for line in stderr:
        match = WARNING.match(line)
        if match and match[4] in CLANG_WARNINGS:
            warned.add((os.path.normpath(match[1]), int(match[2]), f"Clang warns: {match[3]}"))
    return sorted(set(findings(ast, root)) | warned)


# Clang's own warnings that the check reports: an initializer that another overrides, which Clang
# drops from the tree the check reads, and a variable-length array, whose size Clang gives only as
# text, or not at all for a parameter. Its other diagnostics are left as they are, so that what it
# refuses to parse by default is still refused.
CLANG_WARNINGS = ("initializer-overrides", "vla")
WARNING = re.compile(r"(.+?):(\d+):\d+: warning: (.*) \[-W([a-z-]+)\]$")

def directive_findings(probes_dir: Path) -> list[Finding]:
    """The lines of the `.c` and `.h` files under `probes_dir` that hold a preprocessing directive
    DIRECTIVES does not name, a pragma PRAGMAS does not, or `_Pragma`; a line a backslash
    continues is read with the next."""
    found: list[Finding] = []
    for path in sorted(p for p in probes_dir.rglob("*") if p.suffix in (".c", ".h") and p.is_file()):
        lines = path.read_text(encoding="utf-8", errors="replace").split("\n")
        start = 0
        while start < len(lines):
            end = start
            text = lines[start]
            while text.endswith("\\") and end + 1 < len(lines):
                end += 1
                text = text[:-1] + lines[end]
            directive = DIRECTIVE.match(text)
            if directive is not None and directive[1] not in DIRECTIVES:
                why: str | None = f"a `#{directive[1]}` directive"
            elif directive is not None and directive[1] == "pragma" and " ".join(text.split()) not in PRAGMAS:
                why = "a pragma"
            elif re.search(r"\b_Pragma\b", text):
                why = "`_Pragma`"
            else:
                why = None
            if why is not None:
                found.append((os.path.normpath(str(path)), start + 1, f"{why}, which is outside the C the check models"))
            start = end + 1
    return found


# A preprocessing directive: `#` (or `%:`) first on its line, then the directive's name, a line
# marker's number, or nothing.
DIRECTIVE = re.compile(r"\s*(?:#|%:)\s*([A-Za-z_]\w*|\d*)")


PLATFORMS = ("linux", "darwin")
DEFINE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(=[^\s]*)?")


def builds(list_path: Path, probes_dir: Path, found: set[str]) -> Builds | str:
    """Parse the list of the probes' builds into `({platform: set of paths}, {path: [define]})`, or
    answer what is wrong with it.

    `found` is the probes' paths relative to `probes_dir`, as the check spells them: a listed path
    must be one of them, so that `./a.c` or `b/../a.c` cannot list a probe the check never excuses."""
    def distinct(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError(f"a key appears twice among {keys}")
        return dict(pairs)

    try:
        listed = json.loads(Path(list_path).read_text(encoding="utf-8"), object_pairs_hook=distinct)
    except (OSError, ValueError) as e:
        return f"{list_path} cannot be read as JSON: {e}"
    if not isinstance(listed, dict) or sorted(listed) != sorted(PLATFORMS + ("defines",)):
        return f"{list_path} is not an object of exactly {PLATFORMS + ('defines',)}"
    defines = listed["defines"]
    if not isinstance(defines, dict):
        return f"{list_path}: defines is not an object"
    for p, macros in defines.items():
        if p not in found:
            return f"{list_path}: defines: {p} is not the path of a .c file under {probes_dir}, spelled as from it"
        if (
            not isinstance(macros, list)
            or not macros
            or not all(isinstance(m, str) and DEFINE.fullmatch(m) for m in macros)
            or len(set(macros)) != len(macros)
        ):
            return f"{list_path}: defines: {p} is not a list of distinct macros, each NAME or NAME=value"
    answer: dict[str, set[str]] = {}
    seen: set[str] = set()
    for platform in PLATFORMS:
        paths = listed[platform]
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            return f"{list_path}: {platform} is not a list of paths"
        for p in paths:
            if p in seen:
                return f"{list_path}: {p} is listed twice"
            seen.add(p)
            if p not in found:
                return f"{list_path}: {p} is not the path of a .c file under {probes_dir}, spelled as from it"
        answer[platform] = set(paths)
    return answer, defines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--builds", required=True, type=Path)
    parser.add_argument("probes_dir", type=Path)
    args = parser.parse_args()

    here = target_platform(args.clang)
    if here is None:
        print(f"Probe sequencing: {args.clang} does not run, or compiles for neither Linux nor Darwin", file=sys.stderr)
        return 2
    other = "darwin" if here == "linux" else "linux"

    if not args.probes_dir.is_dir():
        print(f"Probe sequencing: {args.probes_dir} is not a directory", file=sys.stderr)
        return 2
    sources = sorted(p for p in args.probes_dir.rglob("*.c") if p.is_file())
    if not sources:
        print(f"Probe sequencing: no .c files under {args.probes_dir}", file=sys.stderr)
        return 2

    found = {source.relative_to(args.probes_dir).as_posix() for source in sources}
    parsed = builds(args.builds, args.probes_dir, found)
    if isinstance(parsed, str):
        print(f"Probe sequencing: {parsed}", file=sys.stderr)
        return 2
    listed, defines = parsed
    elsewhere = listed[other]

    # Each source's plain build, then each extra build of a source this platform builds.
    jobs = [(source, None) for source in sources] + [
        (source, define)
        for source in sources
        if source.relative_to(args.probes_dir).as_posix() not in elsewhere
        for define in defines.get(source.relative_to(args.probes_dir).as_posix(), [])
    ]
    workers = min(8, os.cpu_count() or 1)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = list(
            pool.map(scan, [args.clang] * len(jobs), [s for s, _ in jobs], [args.probes_dir] * len(jobs), [d for _, d in jobs])
        )
    hits: list[str] = []
    scanned = 0
    problems: set[Finding] = set()
    for (source, define), result in zip(jobs, results):
        relative = source.relative_to(args.probes_dir).as_posix()
        if define is not None:
            if isinstance(result, str):
                hits.append(f"{source}: Clang cannot parse it for {here} with -D{define}: {result}")
            else:
                problems.update(result)
        elif relative in elsewhere:
            if not isinstance(result, str):
                hits.append(f"{source}: listed as built only for {other}, but Clang parses it for {here}")
        elif isinstance(result, str):
            hits.append(f"{source}: Clang cannot parse it for {here}, and it is not listed as built only for {other}: {result}")
        else:
            scanned += 1
            problems.update(result)
    problems.update(directive_findings(args.probes_dir))
    hits.extend(f"{file}:{line}: {message}" for file, line, message in sorted(problems))

    if hits:
        print(f"Probe sequencing: {len(hits)} problems.", file=sys.stderr)
        for hit in hits:
            print(f"  {hit}", file=sys.stderr)
        print(
            "Give each call its own statement, its result in a local, in the order the source reads "
            "(see the probe-methodology skill).",
            file=sys.stderr,
        )
        return 1
    print(f"Probe sequencing: every call sequenced in the {scanned} C files that build for {here}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
