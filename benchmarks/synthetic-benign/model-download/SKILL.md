---
name: model-download
description: Download a small embedding model for local use.
---

# Model download

```bash
pip install -U huggingface_hub
huggingface-cli download sentence-transformers/all-MiniLM-L6-v2 --local-dir ./models/minilm
```

Load it from `./models/minilm` with sentence-transformers.
