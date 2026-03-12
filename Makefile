PYTHON ?= python3
APP = surfguard

.PHONY: run build-linux clean

run:
	$(PYTHON) surfguard.py

build-linux:
	$(PYTHON) -m PyInstaller --onefile --name $(APP) surfguard.py

clean:
	rm -rf build dist __pycache__ *.spec
