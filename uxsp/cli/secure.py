import argparse

from uxsp.cli.utils import prompt_password


def secure_send(args: argparse.Namespace) -> None:
    from uxsp import Identity, PublicCard
    from uxsp.secure import Send

    sender_pw = prompt_password("Sender Identity Password: ")
    sender = Identity.load(args.sender, sender_pw)

    with open(args.receiver, encoding="utf-8") as f:
        receiver_card = PublicCard.from_json(f.read())

    print(f"Sending to {receiver_card.name}...")

    if args.file:
        pkg = Send(args.file, sender=sender, receiver=receiver_card)
    elif args.text:
        pkg = Send(args.text, sender=sender, receiver=receiver_card)
    else:
        raise ValueError("Must specify either --file or --text")

    out_path = args.out or "payload.uxsp"
    raw_bytes = pkg.serialize() if hasattr(pkg, "serialize") else pkg.to_json().encode("utf-8")
    with open(out_path, "wb") as f:
        f.write(raw_bytes)

    print(f"Secure payload saved to {out_path}")


def secure_receive(args: argparse.Namespace) -> None:
    import shutil
    from pathlib import Path
    from typing import Any, cast

    from uxsp import Identity
    from uxsp.secure import Receive, SecurePackage

    receiver_pw = prompt_password("Receiver Identity Password: ")
    receiver = Identity.load(args.receiver, receiver_pw)

    with open(args.payload, "rb") as f:
        raw_payload = f.read()
    pkg = (
        SecurePackage.deserialize(raw_payload)
        if hasattr(SecurePackage, "deserialize")
        else SecurePackage.from_json(raw_payload)
    )

    print("Decrypting payload...")
    data = Receive(cast(Any, pkg), receiver=receiver)

    if hasattr(data, "read"):
        out_path = args.out or getattr(data, "filename", "received_file")
        with open(out_path, "wb") as f:
            f.write(data.read())
        print(f"File saved to {out_path}")
    elif isinstance(data, Path):
        if args.out and Path(args.out) != data:
            shutil.move(str(data), str(args.out))
            print(f"File saved to {args.out}")
        else:
            print(f"File saved to {data}")
    else:
        print("Received Data:")
        print(data)
