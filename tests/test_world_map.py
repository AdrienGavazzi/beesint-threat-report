from beesint_threat_report.load.world_map import CLASSES, build_world_map_svg, color_class, map_country_name


def test_no_map_without_country():
    assert build_world_map_svg({}, "Victims") is None


def test_every_positive_count_has_exactly_one_colour():
    for n in range(1, 300):
        assert sum(n >= low and (high is None or n <= high) for low, high, _ in CLASSES) == 1
    assert color_class(0) is None
    assert [color_class(n) for n in (1, 2, 5, 10, 50)] == [0, 1, 2, 3, 4]


def test_map_colours_countries_by_count_and_draws_tiny_ones():
    svg = build_world_map_svg({"US": 172, "FR": 1, "SG": 3}, "Victims <by> country")
    assert 'class="p4" data-c="US" data-i="United States: 172 victims"' in svg
    assert 'class="p0" data-c="FR" data-i="France: 1 victim"' in svg
    assert '<circle class="p1" data-c="SG"' in svg  # trop petit pour un tracé visible
    assert "&lt;by&gt;" in svg


def test_unknown_code_is_ignored_on_the_map():
    svg = build_world_map_svg({"ZZ": 4}, "Victims")
    assert "data-c=" not in svg
    assert map_country_name("ZZ") == "Unknown"
