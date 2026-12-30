from importlib.metadata import distributions

with open("dist/THIRD-PARTY.txt", "w", encoding="utf8") as out:
    for d in distributions():
        print(
            d.name,
            d.version,
            d.metadata.get("License-Expression")
            or d.metadata.get("License", "See upstream distribution"),
            file=out,
        )
        for f in d.files or []:
            if f.name.upper().startswith(("LICENSE", "NOTICE", "COPYING")):
                print(f.locate().read_text(encoding="utf8", errors="replace"), file=out)
