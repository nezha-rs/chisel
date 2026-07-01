use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub async fn pipe_bidirectional<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    tokio::select! {
        copied = tokio::io::copy(&mut ar, &mut bw) => {
            let copied = copied?;
            let _ = bw.shutdown().await;
            Ok((copied, 0))
        }
        copied = tokio::io::copy(&mut br, &mut aw) => {
            let copied = copied?;
            let _ = aw.shutdown().await;
            Ok((0, copied))
        }
    }
}
