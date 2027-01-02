"""Inert Python source only."""
import pytest

from scripts import python_keyword_migrate as api


SOURCE = b"import demo as d\n\ndef convert(text):\n    return d.render(width=text)\n"
SELECT = dict(module="demo", function="render", wrapper="convert", old="width")


def test_alias():
    start = SOURCE.index(b"width")
    assert api.discover(SOURCE, **SELECT) == [dict(line=4, start_byte=start, end_byte=start + 5)]


@pytest.mark.parametrize("source", [
    SOURCE.replace(b"convert(text)", b"convert(d)"), SOURCE.replace(b"return", b"d = text\n    return"),
    SOURCE.replace(b"d.render", b"other.render"), SOURCE.replace(b"width=", b"other="),
    SOURCE.replace(b"demo", b"other"), SOURCE + b"d = 1\n",
])
def test_unbound_or_shadowed(source):
    with pytest.raises(ValueError, match="^Keyword selection withheld$"):
        api.discover(source, **SELECT)


def test_preserve_exact_bytes():
    raw = SOURCE.decode().replace("width=text", "title='雪 width=', width = text  # width\n    ").replace("\n", "\r\n")
    data = b"\xef\xbb\xbf" + raw.encode()
    updated, edits = api.rename(data, **SELECT, new="size")
    start = data.index(b"width =")
    assert updated == data[:start] + b"size" + data[start + 5:]
    assert edits == [dict(line=4, start_byte=start, end_byte=start + 5, before="width", after="size")]


@pytest.mark.parametrize("args", [b"text", b"*text", b"width=text, **text", b"text, width=text",
                                  b"width=text, size=text", b"width=text, width=text"])
def test_unsupported_argument_forms(args):
    with pytest.raises(ValueError):
        api.rename(SOURCE.replace(b"width=text", args), **SELECT, new="size")


def test_atomic_multiple_sites():
    other = b"\ndef other(text):\n    return d.render(width=text)\n"
    wrapper = SOURCE.replace(b"return", b"first = d.render(width=text)\n    return")
    updated, edits = api.rename(wrapper + other, **SELECT, new="pixels")
    assert updated == wrapper.replace(b"width", b"pixels") + other
    assert len(edits) == len(api.discover(wrapper + other, **SELECT)) == 2
    for bad in (b"text", b"height=text", b"width=text, pixels=text", b"**text"):
        with pytest.raises(ValueError):
            api.rename(wrapper.replace(b"width=text", bad, 1), **SELECT, new="pixels")


def test_decline_external_rebinding():
    with pytest.raises(ValueError):
        api.rename(SOURCE + b"def reset():\n    global d\n    d = None\n", **SELECT, new="size")
