import _pickle as cPickle
import base64


def confirmAuth(headers):
    """Get AuthToken from headers, decode it with base64, and load with cPickle to token object

    check if the token is valid and return the data  in token object if it is valid.
    """
    token_str = headers.get("AuthToken")
    if not token_str:
        return None

    try:
        decoded_bytes = base64.b64decode(token_str)
        token_obj = cPickle.loads(decoded_bytes)
    except Exception:
        return None

    if isinstance(token_obj, dict):
        if token_obj.get("is_valid", False) or token_obj.get("isValid", False):
            return token_obj.get("data")
    else:
        is_valid = getattr(
            token_obj, "is_valid", getattr(token_obj, "isValid", None)
        )
        if callable(is_valid):
            is_valid = is_valid()
        if is_valid:
            return getattr(token_obj, "data", None)

    return None
