.PHONY: test eval

test:
	PYTHONPATH=src:. python -m unittest discover -s tests -v

eval:
	PYTHONPATH=src:. python -m eval.run_eval
