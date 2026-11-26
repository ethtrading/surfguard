PYTHON ?= python3
APP = surfguard

.PHONY: run build-linux build-windows test clean

run:
	$(PYTHON) surfguard.py

test:
	$(PYTHON) -m unittest tests.test_link_logic

build-linux:
	./build-linux-deb.sh

build-windows:
	powershell -NoProfile -ExecutionPolicy Bypass -File ./build-windows.ps1

clean:
	rm -rf build dist __pycache__ *.spec
