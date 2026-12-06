# Mini SOC lab app, built by Shuffle's backend from /opt/shuffle/shuffle-apps (hotload).
# frikky/shuffle:app_sdk is the base every Shuffle app uses; it already has requests
# and the Shuffle SDK's dependencies. Nothing is downloaded at build time.
FROM frikky/shuffle:app_sdk

# The base image ships the Shuffle SDK renamed: shuffle_sdk/shuffle_sdk.py became
# /app/walkoff_app_sdk/app_base.py, while its __init__.py still imports .shuffle_sdk,
# so neither name can be imported (found 2026-12-03). Put the two files back under
# their original names as the package shuffle_sdk, which is what Shuffle's generated
# apps install from PyPI. The last command stops the build if the import still fails.
RUN SP=$(python -c "import site; print(site.getsitepackages()[0])") \
 && mkdir -p "$SP/shuffle_sdk" \
 && cp /app/walkoff_app_sdk/__init__.py "$SP/shuffle_sdk/__init__.py" \
 && cp /app/walkoff_app_sdk/app_base.py "$SP/shuffle_sdk/shuffle_sdk.py" \
 && python -c "from shuffle_sdk import AppBase"

COPY src /app
WORKDIR /app
CMD ["python", "app.py"]
