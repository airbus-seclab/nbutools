#!/usr/bin/env python

import argparse
import sys

import graphviz

from GetConfigInfos.common import (
    NbuComponentType,
    format_nbu_version,
    nbu_version_key,
)

OFF_NAME = 0
OFF_TYPE = 1
OFF_VERS = 2
OFF_MAST = 3
OFF_VNET = 4

type_colors = {  # [fill, border/font]
    NbuComponentType.OPSCENTER: ["#ffe6ccff", "#d79b00"],
    NbuComponentType.PRIMARY: ["#d5e8d4", "#82b366"],
    NbuComponentType.MEDIA: ["#f8ceccff", "#b85450"],
    NbuComponentType.CLIENT: ["#dae8fcff", "#6c8ebf"],
    NbuComponentType.UNKNOWN: ["white", "gray"],
}

# Keyed by major.minor (see nbu_version_key): oldest/EOL releases in red,
# current releases in green. Maintenance releases share their minor's colour.
version_colors = {
    "7.5": "firebrick4",
    "7.6": "firebrick3",
    "8.0": "red3",
    "8.1": "orangered2",
    "8.2": "darkorange2",
    "8.3": "orange",
    "9.0": "gold2",
    "9.1": "gold",
    "10.0": "yellow3",
    "10.1": "yellowgreen",
    "10.2": "chartreuse3",
    "10.3": "olivedrab3",
    "10.4": "limegreen",
    "10.5": "forestgreen",
    "11.0": "green3",
    "11.1": "darkgreen",
    "unknown": "gray",
}

DEFAULT_VERSION_COLOR = "gray"


def _version_tuple(key):
    try:
        return tuple(int(part) for part in key.split("."))
    except ValueError:
        return None


def resolve_version_color(code, component_type=None):
    """Colour for a component version, future-proof beyond the catalogue.

    A version we cannot decode ('Unknown', '-') stays the default colour.
    A decodable version absent from ``version_colors`` is placed against the
    known range: newer than the newest catalogued release reuses the newest
    colour (it is current, not unknown), older than the oldest reuses the
    oldest colour; a gap inside the range falls back to the default.
    """
    key = nbu_version_key(code, component_type)
    if key is None:
        return DEFAULT_VERSION_COLOR
    if key in version_colors:
        return version_colors[key]

    target = _version_tuple(key)
    catalogue = sorted(
        (t, color)
        for name, color in version_colors.items()
        if (t := _version_tuple(name)) is not None
    )
    if target is None or not catalogue:
        return DEFAULT_VERSION_COLOR
    if target > catalogue[-1][0]:
        return catalogue[-1][1]
    if target < catalogue[0][0]:
        return catalogue[0][1]
    return DEFAULT_VERSION_COLOR


def parse_args():
    parser = argparse.ArgumentParser(description="Plotter of Netbackup infra")
    parser.add_argument("servers", metavar="PATH", nargs="?")
    return parser.parse_args()


def generate_component(s, component, node_names):
    if component[OFF_NAME] not in node_names:
        node_names.add(component[OFF_NAME])
        version_color = resolve_version_color(component[OFF_VERS], component[OFF_TYPE])
        s.attr(
            "node",
            shape="Mrecord",
            style="filled",
            fillcolor=type_colors.get(component[OFF_TYPE])[0],
            color=type_colors.get(component[OFF_TYPE])[1],
            fontcolor=type_colors.get(component[OFF_TYPE])[1],
        )
        s.node(
            component[OFF_NAME],
            label=component[OFF_NAME] + "|" + component[OFF_TYPE].value,
            rankdir="TB",
        )
        s.edge(
            component[OFF_NAME] + ":s",
            component[OFF_NAME] + ":s",
            style="dotted",
            rankdir="LR",
            arrowhead="dot",
            arrowsize="1.3",
            maxlen=".1",
            color="invis",
            headlabel=format_nbu_version(component[OFF_VERS], component[OFF_TYPE]),
            fontsize="7",
            fontcolor=version_color,
            labeldistance="2",
            fillcolor=version_color,
        )


def generate_link(s, component, node_names):
    generate_component(
        s,
        [
            component[OFF_MAST],
            NbuComponentType.UNKNOWN,
            "unknown",
            "unknown",
            "unknown",
        ],
        node_names,
    )
    s.attr(
        "edge",
        color=type_colors.get(component[OFF_TYPE])[1],
        arrowhead="none",
    )
    s.edge(component[OFF_NAME], component[OFF_MAST])


def generate_legend(s):
    with s.subgraph(name="legend") as c:
        for v in version_colors:
            c.attr(
                "node",
                shape="none",
                style="filled",
                fillcolor="white",
                fontcolor="black",
            )
            c.node(v, v)
            c.edge(v, version_colors.get(v), style="invis", color="white")

            c.attr(
                "node",
                shape="point",
                style="filled",
                width=".15",
                color=version_colors.get(v),
                fillcolor=version_colors.get(v),
                margin="0,0",
                height="0.5",
            )
            c.node(version_colors.get(v), "")

        c.attr(style="filled", bcolor="lightgrey", mindist="0.1")


def generate_dotgraph(servers):
    s = graphviz.Digraph("G")
    s.attr(rankdir="LR")

    components = []
    for line_number, raw_line in enumerate(servers, 1):
        fields = raw_line.strip().split(";")
        if fields == [""]:
            continue
        if len(fields) != 5:
            raise ValueError(f"invalid CSV record on line {line_number}")
        try:
            component_type = NbuComponentType(fields[OFF_TYPE])
        except ValueError as exc:
            raise ValueError(
                f"invalid component type on line {line_number}: {fields[OFF_TYPE]}"
            ) from exc
        components.append([fields[0], component_type, fields[2], fields[3], fields[4]])

    # creation of boxes for each identified component
    node_names = set()
    for component in components:
        generate_component(s, component, node_names)

    # creation of links
    for component in components:
        if (
            component[OFF_MAST] not in {"", "-", "Unknown"}
            and component[OFF_TYPE] != NbuComponentType.OPSCENTER
        ):
            generate_link(s, component, node_names)

    # generate_legend(s)

    return s


def main():
    args = parse_args()
    with open(args.servers) as f:
        servers = f.readlines()
        print(generate_dotgraph(servers))

    return 0


if __name__ == "__main__":
    sys.exit(main())
