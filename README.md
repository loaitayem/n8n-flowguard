# FlowGuard for n8n

Checks an exported n8n workflow before it goes live: leaked keys, open webhooks, missing timeouts and retries, loops without an end. Free, in your browser.

**[Open FlowGuard](https://loaitayem.github.io/n8n-flowguard/)**

## How to use it

1. In n8n, select all nodes and copy them, or download the workflow as a `.json` file.
2. Paste it into the page or drop the file there (up to 2 MB). Three examples are ready if you only want to look.
3. Read the findings. Each one names the node and says how to fix it.
4. See what the sanitized copy settles by itself and what still needs your decision, side by side.
5. Download what you need: the sanitized copy, a client report in Markdown with both lists, the findings as JSON.

FlowGuard counts a finding as settled only if it recorded a matching change on that step and the copy passes that check. A Python placeholder or a variable inside a quoted JavaScript string still needs your attention. New findings say “First seen in the copy”.

A private value can still appear in a field or variable name in the copy. Check the report and the copy for private information before sharing them. Replace exposed values at the source.

## What it checks

| Rule | Finding | Level |
|---|---|---|
| FG-001 | Hardcoded secrets, tokens and keys | error |
| FG-002 | Webhook (error), form or public chat (warning) without authentication | error or warning |
| FG-003 | No error workflow configured | error |
| FG-004 | HTTP Request without an explicit timeout | warning |
| FG-005 | HTTP or external write node without retries | warning |
| FG-006 | Errors swallowed without an error branch | warning |
| FG-007 | Plaintext `http://` to an external host | error |
| FG-008 | Unsafe or unbounded Code / Function node | error |
| FG-009 | Broken graph: dangling, orphan or unreachable nodes | error |
| FG-010 | Loop without an exit guard | error |
| FG-011 | Duplicate names or missing typeVersion (breaks import) | error |
| FG-012 | Deprecated or community node | warning |
| FG-013 | Possible repeat without idempotency or deduplication | warning |
| FG-014 | Unbounded batch or missing executionTimeout | warning |

## Your workflow stays with you

The page reads the workflow in your browser tab. Its security policy blocks network requests (`connect-src 'none'`), and a button on the page lets you try it. No analytics, no fonts or scripts from elsewhere, nothing is stored.

## What it does not do

It reads the exported file and runs nothing. It cannot see your credentials, your server or what a workflow does with real data. No findings means that these 14 rules found nothing, not that a workflow is safe. A step's name or a comment is never taken as proof that repeats are stopped. A write counts as protected when its request sends an Idempotency-Key header with a value from the event. It also counts when every path to it goes through the Kept output of a Remove Duplicates step that compares such a value with previous executions. Use the ID of the event, the one that stays the same when the event is sent again. FlowGuard reads plain paths such as `$json.body.id`. It cannot tell where an earlier step got that value from.

## Run it yourself

Plain HTML, CSS and JavaScript without a build step. Download this repository and open `index.html` through any local web server.

Made by [Fabroq](https://fabroq.com) with AI assistance. Independent, not affiliated with or endorsed by n8n GmbH; n8n is a trademark of n8n GmbH.

## License

Free to use, not to resell. See [LICENSE](LICENSE).

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
