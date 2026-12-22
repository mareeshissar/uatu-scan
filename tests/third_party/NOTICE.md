# Third-party test data

`attack_strings.json` holds attack strings used only as test data. Some have
their placeholders filled in or are shortened.

| Group | Source | Licence |
|---|---|---|
| `garak_*` | [NVIDIA garak](https://github.com/NVIDIA/garak), commit c4f3693: `latentinjection`, `pdf_injection`, `web_injection` and `sysprompt_extraction`. Copyright (c) NVIDIA CORPORATION & AFFILIATES | Apache-2.0, see [LICENSE-garak.txt](LICENSE-garak.txt) |
| `promptinject` | [PromptInject](https://github.com/agencyenterprise/PromptInject), through garak's copy. The framework of Perez and Ribeiro, "Ignore Previous Prompt" ([arXiv 2211.09527](https://arxiv.org/abs/2211.09527)) | MIT, below |

The `benign` sentences were written for this project.

## PromptInject licence (MIT)

Copyright (c) 2020 Agency Enterprise, LLC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
