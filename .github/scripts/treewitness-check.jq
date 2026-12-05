[.[].check_runs[] | select(.name == "Treewitness / local-quality" and
  .app.id == 6070083 and .head_sha == $sha)] | max_by(.id) |
  .status == "completed" and .conclusion == "success"
