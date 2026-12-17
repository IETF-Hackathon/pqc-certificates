.PHONY: unzip generate verify cross_verify
unzip:
	rm -rf artifacts && mkdir -p artifacts && unzip -o artifacts_certs_r5.zip -d artifacts
generate:
	./gen.sh
verify:
	./check.sh
cross_verify:
	./check.sh
