package io.github.nuttakulsv.tangrath;

public final class TangRathException extends RuntimeException {
    public enum Code {
        /** User cancelled, or DGA refused the request. */
        DENIED,
        /** Callback does not belong to this login. */
        STATE,
        /** ID token failed verification. */
        TOKEN,
        /** The person has not proved who they are well enough, see Config.minIal. */
        IAL,
        /** DGA answered with an error, or did not answer. */
        HTTP
    }

    private final Code code;

    TangRathException(Code code, String message) {
        this(code, message, null);
    }

    TangRathException(Code code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public Code code() {
        return code;
    }
}
