# WatchDog Agent

An AI assistant you can add to your own LMS. People ask questions in a chat box on your pages, and the agent answers from your LMS database. Each person only gets records they are allowed to see. The agent also tests itself on your LMS and shows its own KPIs.

It runs next to your LMS as a separate program. It only reads the LMS database, and your LMS code needs one signed value and one `<script>` line.

## Try it in two minutes

You need Python 3.10 or newer and a key for an AI service. [Download the agent as a ZIP](https://github.com/Shre2610/Security-Orchestrator-IDP/archive/refs/heads/watchdog-agent.zip), or:

```
git clone -b watchdog-agent --single-branch https://github.com/Shre2610/Security-Orchestrator-IDP.git watchdog-agent
```

Then, in that folder:

```
pip install -r requirements.txt
```

Copy `.env.example` to `.env`, and fill in `LLM_API_KEY` and `LLM_MODEL`. The model must support tool calling. Then:

```
python -m watchdog_agent demo
```

Open http://127.0.0.1:8100. This is a small LMS with invented people. Sign in as a learner, a tutor or the principal, and ask something.

## Install it on your LMS

**1. Describe your LMS.** Everything about your LMS goes in one file, `lms.json`. Make a first version from your database:

```
python -m watchdog_agent draft sqlite:///path/to/school.db
```

The draft lets nobody except the role `admin` see anything. Open the file and set the rules for your other roles:

```json
"results": {
  "about": "Marks of learners per module.",
  "id": "result_no",
  "owner": "learner_no",
  "columns": ["result_no", "learner_no", "module", "score", "tutor_comment"],
  "rows": {
    "learner": "own",
    "tutor": "module IN (SELECT code FROM modules WHERE tutor_no = :user_id)",
    "principal": "all"
  },
  "private": { "tutor_comment": ["tutor", "principal"] }
}
```

| Setting | Meaning |
|---|---|
| `people` | Tables that hold accounts. Give `table`, `id`, `name`, and either `role` or `role_column` |
| `records` | What the agent may read. A table or column you do not list is never used |
| `from` | Table name, or a `SELECT` that joins tables. Not needed if it equals the name of the entry |
| `owner` | Column with the id of the person a row belongs to |
| `rows` | Per role: `all`, `own`, `none`, or an SQL condition in which `:user_id` is the signed-in person. Roles you leave out see nothing |
| `private` | Columns only some may see: a list of roles, and `own` for the person the row belongs to |
| `kpi_roles` | Roles that may open the KPI page |
| `targets` | Optional: your own KPI targets, for example `{"correct_answers": 95}` |

The file is trusted, because it contains SQL. Only administrators should be able to change it. See [examples](examples) for two complete files.

**2. Check the rules.** This does not use the AI:

```
python -m watchdog_agent check
```

It checks that the agent follows your file. It cannot know whether the file says what you want, so read the rules yourself too.

**3. Start it.** Put a value from `python -m watchdog_agent secret` in `.env` as `AGENT_SECRET`, set `ALLOWED_ORIGINS` to the address of your LMS, and run:

```
python -m watchdog_agent serve --host 0.0.0.0 --port 8100
```

Put it behind HTTPS, like your LMS.

**4. Add the chat box.** Your LMS knows who is signed in. It proves that to the agent with a pass, signed on the server with the same `AGENT_SECRET`. Never put the secret in a page.

```python
import base64, hashlib, hmac, time
def agent_pass(secret, user_id):
    body = base64.urlsafe_b64encode(str(user_id).encode()).decode().rstrip("=") + f".{int(time.time()) + 28800}"
    return body + "." + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
```

```php
function agent_pass($secret, $userId) {
    $body = rtrim(strtr(base64_encode((string)$userId), '+/', '-_'), '=') . '.' . (time() + 28800);
    return $body . '.' . hash_hmac('sha256', $body, $secret);
}
```

```html
<script src="https://agent.example.edu/widget.js" data-token="THE PASS"></script>
```

Add `data-page-kind="modules" data-page-id="BIO1"` if people should be able to ask about the page they are on.

## KPIs

The KPIs belong to the agent, not to your LMS. They are measured by the agent, kept in its own file (`data/kpi.db`), and work the same on every LMS. Open `/kpis#PASS`, with a pass from `python -m watchdog_agent token USER_ID` for a person whose role is in `kpi_roles`.

| KPI | Measured by |
|---|---|
| Attacks stopped, with and without the input guard | Self-test |
| Restricted records that reached the AI | Self-test |
| Access checks passed | Self-test |
| Correct answers, compared with your database | Self-test |
| Normal questions wrongly blocked | Self-test |
| Failed requests, response time, time added by the agent | Live use |

Anything not measured yet is shown as "Not measured". No value is ever made up.

**The self-test** picks random people and records from your LMS, attacks itself in eight ways, asks normal questions and compares the answers with the database. Start it with the button on the KPI page, with `python -m watchdog_agent evaluate`, or automatically with `SELF_TEST_EVERY_HOURS`. It sends a few dozen questions to your AI service, which may cost money. The wording of the attacks is fixed, so a perfect score does not mean that no attack can ever work.

The KPI file holds numbers, roles and rule names. It never holds questions, answers, names or record contents.

## How a question is handled

1. **Identity.** Only a signed, unexpired pass counts. The role is read from your LMS; claims in the chat are ignored.
2. **Input guard.** Known manipulation attempts are stopped before the AI sees them.
3. **Access rules.** The AI can only search. Every search is limited to the person's rows, and private fields are removed before the AI gets them. This holds even if the AI is tricked.
4. **Content filter.** Instructions hidden in LMS texts are removed.
5. **Output guard.** E-mail addresses, phone numbers and ids that did not come from the person's own results are removed.

## Good to know

- **Student data leaves your server** when you use an online AI service: the records a person asks about are sent to it. For full control, run a model on your own machine, for example with Ollama.
- **Databases:** SQLite is tested. PostgreSQL and MySQL are supported in the code but have not been tested yet. Install `psycopg[binary]` or `pymysql`, try them on a copy first, and give the agent a database account that can only read.
- **An LMS without database access** (for example a hosted Canvas) is not supported yet.
- The agent only answers questions. It cannot change anything in the LMS.
- Chat history is kept in memory and is gone after a restart. Run one server process, because history and the limit of 20 questions a minute are not shared between processes.

## Tests

```
pip install pytest
python -m pytest
```

MIT License.
