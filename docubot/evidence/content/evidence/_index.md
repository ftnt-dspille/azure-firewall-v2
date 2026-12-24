---
title: "Azure Firewall v2: evidence"
weight: 1
---

The Firewall connector reads firewall state. The inspect playbook is the run
this box can prove: the block playbook's runs all ended through an errored
retry, so no block action is shown.

The connector's Configurations tab with the azure-firewall-v2-lab configuration
selected.

<!-- step: ev01-01-configuration -->
![firewall-01-configuration](firewall-01-configuration.png?height=600px)

The Inspect Azure Firewall run, FINISHED, from the executed logs.

<!-- step: ev01-04-usecase-run -->
![firewall-04-usecase-run](firewall-04-usecase-run.png?height=600px)

The OUTPUT pane of the Get Firewall step, the live firewall response.

<!-- step: ev01-05-step-output -->
![firewall-05-step-output](firewall-05-step-output.png?height=600px)
