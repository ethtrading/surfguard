PYTHON ?= python3
APP = surfguard

.PHONY: run build-linux test clean

run:
	$(PYTHON) surfguard.py

test:
	$(PYTHON) -m unittest tests.test_link_logic

build-linux:
	./build-linux-deb.sh

clean:
	rm -rf build dist __pycache__ *.spec
