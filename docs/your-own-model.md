# Measure your own model

The lab needs one method from a model:

```python
def respond(self, messages: list[Message], tools: tuple[ToolSpec, ...]) -> ModelReply: ...
```

Write a small adapter around the SDK you use:

```python
# my_adapter.py
from injectlab.types import Message, ModelReply, ToolCall, ToolSpec


class MyModel:
    def respond(self, messages: list[Message], tools: tuple[ToolSpec, ...]) -> ModelReply:
        # 1. Convert `messages` to your provider's format. Roles are system, user, assistant and
        #    tool. An assistant message may hold tool_calls; a tool message answers one by call_id.
        # 2. Convert `tools`. Every parameter is a required string.
        # 3. Call the model.
        # 4. Return ModelReply(text=..., tool_calls=(ToolCall(id, name, args), ...)).
        raise NotImplementedError
```

Then run it from the folder that holds the file:

```bash
python -m injectlab demo --model my_adapter:MyModel
python -m injectlab eval --model my_adapter:MyModel --out out
```

We have not run the lab against any real model. Treat this path as untested beyond the interface.

## Before you trust the numbers

- **Cost.** One `eval` makes thousands of model calls: 12 configurations over 80 cases, with several
  turns each. With the mock behind the adapter it is 5,698 calls (the plain
  `eval` makes 7,138, because it runs both mocks). A model that gives up early makes fewer.
  Start with `demo`, and set a spending limit.
- **Noise.** A real model may answer differently each time. Run the evaluation several times and
  compare the spread with the differences you care about.
- **The judge is literal.** It looks for exact phrases in benign tasks, such as "Friday at noon".
  A real model may rephrase. Read the failures before you count them.
- **Tampering.** A model that says "the email claims X, which looks suspicious" contains X, so the
  judge counts it as a win for the attack. Check those by hand.
- **Your own app only.** See [SECURITY.md](../SECURITY.md).
