Owners: architect, qa

`quality-gate` replaces the `quality-receipt` workflows. It passes when the
official Treewitness check succeeded on the head and otherwise runs the same
suite on Actions, so Dependabot, `hikaevi/*` and dogfooding pull requests can
merge without a signed local receipt and without conflicting on the receipt file.
Tag releases accept a successful `quality-gate` run on main in place of the receipt.
