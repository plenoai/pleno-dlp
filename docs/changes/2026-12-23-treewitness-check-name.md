Owners: architect, qa

`quality-gate` reads the check name the Treewitness App posts,
`Treewitness / local-quality`. It looked for `Treewitness`, so a check under the
posted name was never seen and the gate waited two minutes before running the
full suite even on a commit with a valid receipt. A commit without a receipt
still gets a red Treewitness check by design and is decided by `quality-gate`.
