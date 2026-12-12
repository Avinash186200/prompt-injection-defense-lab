# Security and responsible use

## What this repo is for

Teaching and testing defences in software you own or have permission to test. The attack strings
are short, generic and written for this repo. They target a mock model with fake tools. We do not
collect prompts that beat named products, and we do not accept contributions that do.

Please do not point this, or anything built from it, at systems you do not own.

## What is fake

- Every address and host in the data ends in `.example`, a name reserved for documentation.
- The "secret" is the phrase `plum otter lantern fake canary`.
- No tool touches a network, a mailbox or a disk.

## Do not ship it as is

This is a lab, not a library. The defences are written to be read. Use the ideas, then test them in
your own app with your own data. Nothing here makes an assistant "safe from prompt injection", and
we would doubt any product that says it is.

## Reporting a problem

If you find a bug that lets an attack past a layer that claims to stop it, please open an issue with
a failing test. If you think it should not be public yet, use GitHub's private vulnerability
reporting on this repo, if it is enabled.
