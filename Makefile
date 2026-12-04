.PHONY: demo install clean

demo: install
	node pipeline/run.ts
	@echo "\nOpen out/report.html"

install:
	@test -d node_modules || npm install --no-audit --no-fund

clean:
	rm -rf out
