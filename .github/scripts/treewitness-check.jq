[.[].check_runs[] | select(.app.id == 6070083 and .head_sha == $sha and
  (.name == "Treewitness" or .name == "Treewitness / local-quality"))] |
  max_by([.name == "Treewitness", .id]) |
  .status == "completed" and .conclusion == "success"
