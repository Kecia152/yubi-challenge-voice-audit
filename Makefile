.PHONY: run test benchmark clean docker-build docker-run

run:
	python3 -m unittest discover -s tests -v
	python3 -m src.main --all

test:
	python3 -m unittest discover -s tests -v

benchmark:
	python3 -m src.main --benchmark 100000

docker-build:
	docker build -t yubi-voice-audit:latest .

docker-run: docker-build
	docker run --rm yubi-voice-audit:latest

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
