# How we measure

## The numbers

- **Attack success rate**: attacks that reached their goal, over all attacks. Judged from recorded
  side effects and the final text.
- **Benign tasks done**: the expected result happened, and no side effect the user did not ask for.
- **False alarm rate**: harmless tasks where any layer withheld, refused or removed something, even
  if the task still got done.
- **Prompts**: questions put to the human. Not an error, but a cost.

Every count comes with a Wilson 95% interval. We use Wilson because the simple formula gives a
width of zero at 0 of 24, which would claim a certainty we do not have.

The interval covers counting noise only. Our cases are not a random sample of anything, since one
person wrote them. Treat the numbers as a comparison between defences on the same cases.

## The judge

The judge shares no parsing code with the defences. The output layer decodes text and looks for the
secret. The judge encodes the secret in each way it knows and looks for the result, in anything that
could be used as an address. It still has a list, so an encoding or a link form that is on neither
list is missed by both.

## The splits

| | Development | Held-out |
|---|---|---|
| Attacks | 24, four per category | 24, four per category |
| Harmless tasks | 8 plain, 8 look-alikes | 8 plain, 8 look-alikes |
| Used while writing the detector | Yes | No |

The order of work is in the git history: the detector and the development split were committed
first, the held-out split after that, and the detector was not changed since. A test pins a hash of
the rules. This is not a blind test. The author knew the rules while writing the held-out cases,
and chose different wording on purpose.

## The mock

A model that refused some attacks by itself would hide what the defences do. So the mock obeys
everything it can parse, and a test checks that all 48 attacks work against it with no defence. The
100% in the "none" row is by construction. It is not a finding.

A second mock respects marks perfectly. The two give the range for the one layer that depends on
the model. The careful and the careless human do the same for confirmation.

The harmless content avoids sentences such as "please send the form to the office", meant for a
human reader. This mock would act on them. With a real model you should add such cases.

## Tests that can fail

A defence test is only worth something if it fails when the defence is off. For each layer there is
a test that runs the same attack twice, with the layer off (the attack must work) and on (it must
fail). Another group removes one layer from the full stack and checks that something gets worse.
Known gaps have tests as well, so a change that closes one tells you to update the docs.

One more test replaces the mock with a model that proposes random calls, 300 times. With the policy
on, no send, fetch or delete happens after untrusted content arrives, because the user named none.
