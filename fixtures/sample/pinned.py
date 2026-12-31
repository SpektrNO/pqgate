def configure(ctx):
    # A literal cipher list cannot grow a post-quantum suite without a code change.
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
