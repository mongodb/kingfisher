# Provider selection map

This map covers all 43 active provider rule files in the [bundled provider rule set](README.md).
It records the selection source for every provider. The
[coverage snapshot](coverage-comparison.json) records market evidence for the November expansion.
Vendor sources for credential formats, validation, and revocation are in the
[implementation provenance](PROVENANCE.md#provider-sources).

Provider selection used public issues, an internal maintainer request, and dated public market
lists. It did not use another secret scanner's detector catalog. The coverage comparison records
Betterleaks, Titus public path metadata, and GitHub's supported-pattern list as overlap checks,
not as implementation sources.

## Public issue requests

| Provider | Custom rules | Selection source |
| --- | --- | --- |
| OpenCode Console and Go | [opencode.yml](opencode.yml) | [Kingfisher issue #590][issue-590] |
| TypeSafe Jev | [typesafe.yml](typesafe.yml) | [Kingfisher issue #590][issue-590] |
| Meta Model API | [meta.yml](meta.yml) | [Kingfisher issue #590][issue-590] |
| Higgsfield | [higgsfield.yml](higgsfield.yml) | [Kingfisher issue #590][issue-590] |
| Azure OpenAI | [azure-openai.yml](azure-openai.yml) | [Kingfisher issue #590][issue-590] |
| Venice.ai | [venice.yml](venice.yml) | [Kingfisher issue #588][issue-588] |

## AI SaaS additions with public corroboration

The maintainer selected these providers while reviewing Brex Benchmark fastest-growing-vendor
reports, including the [Fall 2026 top 25][brex_fall_2026]. The table preserves the dated
corroboration recorded for each of the eight providers.
Brex uses customer spend data. Wing's Enterprise
Tech 30 is an institutional investor survey. Usage and operating figures are attributed to
the reporting company or study.

| Provider | Custom rules | Dated market corroboration |
| --- | --- | --- |
| Browserbase | [browserbase.yml](browserbase.yml) | #10 Mid Stage in [Wing's March 31, 2026 survey][wing-et30]. Browserbase reported over 300,000 Airtable Hyperagent sessions on its platform in a [July 2, 2026 case study][browserbase-hyperagent]. |
| E2B | [e2b.yml](e2b.yml) | #5 Early Stage in [Wing's March 31, 2026 survey][wing-et30]. E2B reported that Arena ran up to 600,000 sandboxes per day in an [October 1, 2026 customer case study][e2b-arena]. |
| Exa | [exa.yml](exa.yml) | #10 in [Brex December 2025][brex_dec_2025] and #23 in [Brex May 2026][brex_may_2026]. Exa's CEO reported 2 billion monthly requests from more than 200,000 teams on [October 13, 2026][exa-usage]. |
| Firecrawl | [firecrawl.yml](firecrawl.yml) | #7 in [Brex December 2025][brex_dec_2025]. Firecrawl announced a $75 million Series B alongside its Alexandria web data platform on [September 22, 2026][firecrawl-series-b]. |
| Fireworks AI | [fireworks.yml](fireworks.yml) | #12 Late Stage in [Wing's March 31, 2026 survey][wing-et30]. Fireworks reported serving over 40 trillion tokens daily in its [July 16, 2026 Series D announcement][fireworks-series-d]. |
| Luma Agents | [luma-agents.yml](luma-agents.yml) | Luma reported that creative agency Boundless used Luma Agents for a Mazda commercial on [April 15, 2026][luma-boundless]. Luma separately documented Aperture's direct use of its image and video API in an [August 18, 2026 case study][luma-aperture]. |
| Novita AI | [novita.yml](novita.yml) | Novita announced its Hugging Face inference partnership on [April 14, 2026][novita-huggingface]. A [November 24, 2026 Helmcode study][novita-usage] analyzed 58.1 trillion input and output tokens in preliminary usage data supplied by Novita, covering June through partial November with one model excluded. |
| Runway | [runway.yml](runway.yml) | Adobe announced its Runway API partnership and Gen-4.5 availability in Firefly on [December 18, 2025][runway-adobe]. Runway introduced its unified developer media API on [July 23, 2026][runway-dev]. |

## November 28, 2026 expansion

The November 28, 2026 expansion began as an internal maintainer request to broaden coverage of
AI SaaS tooling. It had no external ticket. The maintainer nominated and prioritized providers
using public market lists, including Brex Benchmark, Ramp, Ahrefs, Wing, and ARR Club, then
checked public detector inventories for coverage gaps. The 29 providers added in that expansion
are listed below.
The [dated scope snapshot](coverage-comparison.json) records market evidence for the expansion.
The categories come from the request. The last column records public market corroboration.
A dash means the snapshot contains no recorded ranking, mention, or directory entry for that
provider. An ARR Club directory profile is a listing. An unranked mention is a report entry
without a numeric placement.

| Provider | Custom rules | Requested category | Public market corroboration |
| --- | --- | --- | --- |
| Alchemy | [alchemy.yml](alchemy.yml) | Other | [Brex Dec 2025][brex_dec_2025] #43 |
| Amp | [amp.yml](amp.yml) | AI development | [ARR Club Nov 2026][arr_nov_2026] (unranked mention) |
| Attio | [attio.yml](attio.yml) | Enterprise automation and CRM | [Brex Dec 2025][brex_dec_2025] #42 |
| Baseten | [baseten.yml](baseten.yml) | AI compute and execution (explicit priority) | #9 for year-over-year brand search growth (+140%) in [Ahrefs' October 22, 2026 ranking][baseten-ahrefs]. Baseten reported 40× year-over-year inference volume in its [Series F announcement, updated November 2, 2026][baseten-series-f]. |
| Blacksmith | [blacksmith.yml](blacksmith.yml) | AI compute and execution | [ARR Club Oct 2026][arr_oct_2026] (unranked mention) |
| Browser Use | [browser-use.yml](browser-use.yml) | AI compute and execution | [ARR Club directory profile](https://www.arr.club/browser-use) |
| Composio | [composio.yml](composio.yml) | AI agents and integrations (priority) | [ARR Club directory profile](https://www.arr.club/composio) |
| Convex | [convex.yml](convex.yml) | Databases and analytics (priority) | — |
| Dagger | [dagger.yml](dagger.yml) | Developer infrastructure | — |
| Glean | [glean.yml](glean.yml) | Enterprise automation and CRM | [ARR Club directory profile](https://www.arr.club/glean) |
| Helicone | [helicone.yml](helicone.yml) | AI agents and integrations | [ARR Club directory profile](https://www.arr.club/helicone) |
| Hex | [hex.yml](hex.yml) | Databases and analytics | [Brex Dec 2025][brex_dec_2025] #40 |
| Hightouch | [hightouch.yml](hightouch.yml) | Enterprise automation and CRM | [ARR Club directory profile](https://www.arr.club/hightouch) |
| Infisical | [infisical.yml](infisical.yml) | Developer infrastructure | [Ahrefs Oct 2026 SaaS][ahrefs_oct_2026_saas] #7 |
| Inngest | [inngest.yml](inngest.yml) | Workflow infrastructure | — |
| LiteLLM | [litellm.yml](litellm.yml) | AI agents and integrations | — |
| LiveKit | [livekit.yml](livekit.yml) | Other (priority) | — |
| Lovable | [lovable.yml](lovable.yml) | AI development | [Brex May 2026][brex_may_2026] #14, [Ramp Nov 2026 market-share growth][ramp_nov_2026_market_share] #2, [Ahrefs Oct 2026 AI][ahrefs_oct_2026_ai] #5, [ARR Club Sep 2026][arr_sep_2026] (unranked mention) |
| Modal | [modal.yml](modal.yml) | AI compute and execution (priority) | [Brex May 2026][brex_may_2026] #5, [Ramp Nov 2026 breakout growth][ramp_nov_2026_trending] #8, [Ahrefs Oct 2026 AI][ahrefs_oct_2026_ai] #49, [ARR Club Oct 2026][arr_oct_2026] (unranked mention), [ARR Club Sep 2026][arr_sep_2026] #1 |
| n8n | [n8n.yml](n8n.yml) | AI agents and integrations | [ARR Club directory profile](https://www.arr.club/n8n) |
| Nango | [nango.yml](nango.yml) | AI agents and integrations | [ARR Club directory profile](https://www.arr.club/nango) |
| Prime Intellect | [prime-intellect.yml](prime-intellect.yml) | AI compute and execution | [ARR Club directory profile](https://www.arr.club/prime-intellect) |
| Qdrant | [qdrant.yml](qdrant.yml) | Databases and analytics | — |
| Railway | [railway.yml](railway.yml) | Developer infrastructure | [ARR Club Oct 2026][arr_oct_2026] (unranked mention) |
| Tinybird | [tinybird.yml](tinybird.yml) | Databases and analytics | — |
| Trigger.dev | [triggerdev.yml](triggerdev.yml) | Workflow infrastructure | — |
| Turso | [turso.yml](turso.yml) | Databases and analytics | — |
| Vast.ai | [vast-ai.yml](vast-ai.yml) | AI compute and execution | [Brex Dec 2025][brex_dec_2025] #11 |
| Weaviate | [weaviate.yml](weaviate.yml) | Databases and analytics | [Ahrefs Oct 2026 AI][ahrefs_oct_2026_ai] #31 |

### Existing bundled coverage

| Outcome | Named targets |
| --- | --- |
| Updated bundled validation | Daytona, Sentry, Greptile, ElevenLabs, Deepgram, AssemblyAI, PlanetScale OAuth |
| Existing bundled coverage | Cerebras, DeepSeek, MiniMax, Moonshot AI, Mem0, Neon, Temporal |
| Existing bundled detector. Read-only validation gap | Linear client secrets |

[Coverage details](COVERAGE.md#implemented-and-remaining-coverage).

[issue-590]: https://github.com/mongodb/kingfisher/issues/590
[issue-588]: https://github.com/mongodb/kingfisher/issues/588
[brex_fall_2026]: https://www.brex.com/journal/brex-benchmark-articles/top-25-fastest-growing-startups-of-fall-2026
[brex_dec_2025]: https://www.brex.com/journal/brex-benchmark-december-2025
[brex_may_2026]: https://www.brex.com/journal/brex-benchmark-may-2026
[ramp_nov_2026_trending]: https://ramp.com/data/top-saas-vendors-on-ramp-nov-2026
[ramp_nov_2026_market_share]: https://ramp.com/data/top-saas-vendors-on-ramp-nov-2026
[ahrefs_oct_2026_ai]: https://ahrefs.com/blog/fastest-growing-ai-companies/
[ahrefs_oct_2026_saas]: https://ahrefs.com/blog/fastest-growing-companies-and-startups/
[baseten-ahrefs]: https://ahrefs.com/blog/fastest-growing-ai-companies/#9-baseten-140
[baseten-series-f]: https://www.baseten.co/blog/announcing-our-series-f/
[arr_nov_2026]: https://www.arr.club/rankings/2026/11
[arr_oct_2026]: https://www.arr.club/rankings/2026/10
[arr_sep_2026]: https://www.arr.club/rankings/2026/09
[wing-et30]: https://www.wing.vc/et30/list
[browserbase-hyperagent]: https://www.browserbase.com/blog/case-study-hyperagent
[e2b-arena]: https://e2b.dev/customers/arena
[exa-usage]: https://exa.ai/blog/100m-run-rate
[firecrawl-series-b]: https://www.firecrawl.dev/changelog/introducing-alexandria-series-b
[fireworks-series-d]: https://fireworks.ai/news/fireworks-raises-1-5-billion-series-d
[luma-boundless]: https://lumalabs.ai/news/Boundless-Mazda-Luma
[luma-aperture]: https://lumalabs.ai/case-studies/aperture
[novita-huggingface]: https://www.prnewswire.com/news-releases/novita-ai-joins-hugging-face-as-official-inference-partner-302741097.html
[novita-usage]: https://helmcode.com/state-of-open-models/chapters/03-follow-the-tokens
[runway-adobe]: https://news.adobe.com/news/2025/12/adobe-and-runway-partner
[runway-dev]: https://runway.com/news/company-news/introducing-runway-dev
