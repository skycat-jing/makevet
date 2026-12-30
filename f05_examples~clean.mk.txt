# A Makefile makevet reports nothing on.

PYTHON ?= python3
DIST := dist
VERSION := $(shell cat VERSION)

.PHONY: all test dist clean

all: test

test:
	$(PYTHON) -m unittest discover -s tests

dist: test
	$(PYTHON) -m build --outdir $(DIST)

clean:
	rm -rf $(DIST)
