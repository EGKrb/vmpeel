"""peel's layers for the files that are not native programs: .NET assemblies, Java classes and archives, Android
packages, frozen Python programs, scripts. Each module identifies its format (with evidence) and takes its layers
off statically: nothing of the file is run (the bytecode interpreter of java.py runs decryptors in Python, on a
whitelist of operations)."""
