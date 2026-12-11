#!/bin/bash

# The TLM Plugin SDK is served from a public GitHub Pages Maven repository
# (https://digicert.github.io/tlm-plugins-sdk-dist), so no authentication is required.

mvn clean package -s settings.xml -U

if [ $? -ne 0 ]; then
    echo "Build failed. Exiting."
    exit 1
fi

# newest version folder: plugin-dist/<version>/ (ZIP + configuration.json + README.md)
pushd "$(ls -td ./plugin-dist/*/ | head -1)"
CHECKSUM_FILE="checksums"
echo ""> $CHECKSUM_FILE
echo "SHA2 checksum for TPM" >> $CHECKSUM_FILE
echo "\`\`\`" >> $CHECKSUM_FILE
shasum -a 256 *.zip >> $CHECKSUM_FILE
echo "\`\`\`" >> $CHECKSUM_FILE
cat $CHECKSUM_FILE
popd
