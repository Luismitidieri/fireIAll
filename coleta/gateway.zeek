@load ./conexoes

redef Log::default_rotation_interval = 5min;

function gateway_rotation(info: Log::RotationFmtInfo): Log::RotationPath
    {
    local opened = double_to_count(time_to_double(info$open));
    local closed = double_to_count(time_to_double(info$close));
    local prefix = info$path;

    # Preserve registros de início e de desligamento fora dos lotes regulares.
    if ( info$terminating || info$close - info$open < 290secs || info$close - info$open > 310secs )
        prefix = fmt("%s-parcial", prefix);

    return Log::RotationPath($file_basename=fmt("%s.%d.%d", prefix, opened, closed));
    }

redef Log::rotation_format_func = gateway_rotation;
