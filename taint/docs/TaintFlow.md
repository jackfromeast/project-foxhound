# TaintFlow

Foxhound will trace the flow of tainted strings throughout the engine inside a "TaintFlow" datastructure (available from JavaScript as the "flow" property). 
The flow is made up of several nodes, one for each operation that was performed on the tainted data. The taint flow tracing is currently considered a "best-effort" service.

Mainly two types of operations are currently recorded in the taint flow: function calls and JavaScript string operations.


## Function calls

These are added to any tainted string arguments during a function call. Their purpose is to help identify the vulnerable code in the application.
The engine will generally fail to record function call information when executing in one of the JIT modes (instead of the interpreter). As such, functions
that are used often by the application will likely not show up in the trace.


## String operations

These are added during processing of JSString objects in native C++ code. They should be available for most (ideally all) of the String.prototype methods.
In theory, they should still be available during JIT execution, however, a few methods are actually "inlined" by the JIT compiler and will thus not be recorded.


## What a flow leaves out

Every operation on a text adds a node to the flow of each of its ranges, and the nodes of all earlier rounds stay alive. A loop that builds a text, such as `s += c`, would so keep the square of its rounds: 8 million nodes for a text of 4,000 pieces. The joins inside of `replace` with a regular expression are such a loop.

So an operation that only moves text has at most three nodes for one place in the code among the last 64 nodes of a flow. The third one has `repeats: true`, which says that the operation ran there three times or more. Further rounds add no node, and their operands are not kept. The operations are `concat`, `slice`, `split`, `substr`, `substring`, `Array.join` and the `function` nodes of calls.

Every other operation has a node for each time that it ran, also in a loop: sources, sinks, encoders and decoders, `replace`, `trim`, `toLowerCase`, `match` and all others that change the characters or test them. A loop that takes a text through more than 21 places in each round is not found either. A node never changes once it is made, so a text that took a flow before the loop went on keeps it as it was.

The nodes that one operation adds to the ranges of a text share one copy of the operation. A join of two texts with taint has two, which name the side of the range (`tainted:LR:L` and `tainted:LR:R`), and a third one for a range across both.
