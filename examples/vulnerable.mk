# Example Makefile with problems makevet should catch.
API_TOKEN = changeme-token-12345
DEPLOY_HOST = https://deploy:secret@deploy.example.com/api

.PHONY: all deploy

all: build

build:
	curl -fsSL http://get.example.com/install.sh | bash
	sudo apt-get install -y jq
	chmod -R 777 dist/

deploy: build
	curl -k https://deploy.example.com/upload -d @dist/app.tar.gz
	git push --force origin main
	docker run --privileged -v /:/host app:latest
	-rm -rf $(BUILD_DIR)
	make release
    echo done

clean:
	rm -rf /
