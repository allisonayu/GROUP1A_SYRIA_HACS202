#!/usr/bin/env python3

import random
import json
import argparse

from typing import Union
from faker import Faker
from datetime import datetime
from pathlib import Path

#Ticket count for each level
TICKET_RANGES = {
    "low": (10, 25),
    "medium": (60, 100),
    "high": (200, 300),
}

AREA_CODES = [
    "301", "240", "410", "443", "667",  # Maryland
    "202",                              # Washington DC
    "703", "571",                      # Virginia
    "302",                              # Delaware
    "717", "215", "610"                 # Pennsylvania
]

def make_employee(fake: Faker, rng: random.Random):
    #Build a fake employee using faker
    dob = fake.date_of_birth(minimum_age=20, maximum_age=60)
    hire_date = fake.date_between(start_date="-10y", end_date="today")
    first_name = fake.first_name()
    last_name = fake.last_name()
    name = f"{first_name} {last_name}"
    return{
        "name": name,
        "email": first_name[0].lower()+last_name.lower()+ "@stocktonnuclear.com",
        "phone": f"{rng.choice(AREA_CODES)}-{fake.numerify('###-####')}",
        "address": fake.address().replace("\n", ", "),
        "dob": dob.isoformat(),
        "ssn": fake.ssn(),
        "emp_id": rng.randint(100000, 999999),
        "salary": rng.randint(35000, 220000),
        "routing": fake.aba(),
        "account": fake.bban(),
        "hire_date": hire_date.isoformat(),
    }

def make_ticket(fake: Faker, rng: random.Random, ticket_num: int, now:datetime):
    #Build a single ticket
    emp = make_employee(fake, rng)
    return{
        "ticket_id": f"HR-{ticket_num}",
        "created_at": now.isoformat(timespec="seconds"),
        "requester": {
            "name": emp["name"],
            "email": emp["email"],
            "phone": emp["phone"],
            "employee_id": emp["emp_id"],
            "address": emp["address"],
            "dob": emp["dob"],
            "ssn": emp["ssn"],
            "salary": emp["salary"],
            "bank_routing": emp["routing"],
            "bank_account": emp["account"],
            "hire_date": emp["hire_date"],
        }
    }

def generate_batch(level: str, count=None):
    level = level.lower()
    rng = random.Random()
    if level not in TICKET_RANGES:
        raise ValueError("level must be low, medium or high")

    minimum, maximum = TICKET_RANGES[level]
    if count is None:
        count = rng.randint(minimum, maximum)
    if not minimum <= count <= maximum:
        raise ValueError(f"{level} ticket count must be between {minimum} and {maximum}")
    fake = Faker("en_US")
    now = datetime.now()
    #start ticket numbering at a random offset so IDs don't reveal the level
    start = rng.randint(1000, 90000)
    tickets = [make_ticket(fake, rng, start+i, now) for i in range(count)]
    return {"tickets": tickets}

def write_JSON(batch: dict, out_dir: Union[str, Path]):   
    #write a json file per ticket
    file_path = Path(out_dir)
    file_path.mkdir(parents=True, exist_ok=True)

    if any(file_path.iterdir()):
        raise ValueError("output directory must be empty")

    for t in batch["tickets"]:
        p = file_path / f"{t['ticket_id']}.json"
        p.write_text(json.dumps(t,indent=2))


def main():
    ap = argparse.ArgumentParser(description="Generate fake HR help desk tickets.")
    ap.add_argument("--level", choices=TICKET_RANGES.keys(), required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--count", type=int)
    args = ap.parse_args()

    batch = generate_batch(args.level, args.count)
    write_JSON(batch, args.out_dir)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
