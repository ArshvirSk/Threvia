"""Label definition for the next-window risk target.

EXACT DEFINITION
----------------
For a row ``(host h, window t)``:

    y = 1  iff  in window t+1, h is either
                 (a) the source of at least one flow labelled non-BENIGN
                     ("h will attack"), or
                 (b) the destination of at least one flow labelled non-BENIGN
                     ("h will be attacked / be a victim").

    y = 0  otherwise -- including when h has no traffic at all in t+1.

Only the *immediately following* aligned window counts. If that slot has no
events in the dataset at all (the capture only covers working hours, so 12:59
is followed by 01:00 the next morning), the row is dropped (``label_next=-1``)
rather than labelled 0; otherwise the model would learn that every host is
safe right before a 12-hour blackout.

The label intentionally does not separate attacker from victim: the product
question is "which host should an analyst look at next", and both roles need
attention. ``label_role`` records which side(s) fired.

``attack_flows_now`` is the per-window involvement count computed by
``risk.features``. It is label-derived and is therefore NEVER a model feature;
it only exists to build the target and the kill-chain state.
"""
from __future__ import annotations

import pandas as pd

LABEL_COLUMN = "label_next"
ROLE_COLUMN = "label_role"


def add_next_window_labels(table: pd.DataFrame) -> pd.DataFrame:
    """Attach ``label_next`` and ``label_role`` to a host×window table.

    A host with no row in t+1 is *not* a missing label: it simply means the
    host had no traffic, so it cannot have attacked or been attacked. Only a
    globally missing window (no events at all) produces -1. This is why labels
    are computed with a merge on the global window index rather than a per-host
    ``shift`` -- a shift would silently drop most zero rows.
    """
    if table.empty:
        out = table.copy()
        out[LABEL_COLUMN] = pd.Series(dtype="int64")
        out[ROLE_COLUMN] = pd.Series(dtype="object")
        return out

    required = {
        "host", "window_idx", "window_start", "attack_flows_now",
        "attack_as_src_now", "attack_as_dst_now",
    }
    missing = required - set(table.columns)
    if missing:
        raise ValueError(f"missing columns for labelling: {sorted(missing)}")

    ordered = table.copy()
    global_windows = set(ordered["window_idx"].unique())

    future = ordered[[
        "host", "window_idx", "attack_flows_now", "attack_as_src_now", "attack_as_dst_now",
    ]].rename(columns={
        "attack_flows_now": "next_attack_flows",
        "attack_as_src_now": "next_attack_src",
        "attack_as_dst_now": "next_attack_dst",
    })
    future["window_idx"] = future["window_idx"] - 1  # row applies to the previous slot
    merged = ordered.merge(future, on=["host", "window_idx"], how="left")

    next_exists = (merged["window_idx"] + 1).isin(global_windows)
    attacked_next = merged["next_attack_flows"].fillna(0) > 0
    merged["next_window_exists"] = next_exists
    merged[LABEL_COLUMN] = (next_exists & attacked_next).astype(int)
    merged.loc[~next_exists, LABEL_COLUMN] = -1

    roles = []
    for is_src, is_dst, valid in zip(
        merged["next_attack_src"].fillna(0),
        merged["next_attack_dst"].fillna(0),
        next_exists,
    ):
        if not valid:
            roles.append(None)
        elif is_src and is_dst:
            roles.append("attacker_and_victim")
        elif is_src:
            roles.append("attacker")
        elif is_dst:
            roles.append("victim")
        else:
            roles.append("none")
    merged[ROLE_COLUMN] = roles

    merged = merged.drop(columns=[
        "next_attack_flows", "next_attack_src", "next_attack_dst",
    ])
    return merged.sort_values(["window_start", "host"]).reset_index(drop=True)
