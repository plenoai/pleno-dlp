Owners: architect, qa

Retire `anonymize/packages/training/scripts/runpod_train.py`, which called the
RunPod REST API v1 that is no longer available. `make runpod-train-ja` and
`make runpod-train-en` now fail with a pointer to the runbook, without any
network call. The runbook describes training on a pod created through the RunPod
MCP or console, uploads only the train and dev splits, and deletes the pod by
the ID that was created. The training extra no longer declares `requests`.
Model release gates are unchanged.
